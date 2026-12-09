#!/usr/bin/env python3
"""
Zero-idle-CPU companion service for ak_rtsp cameras:
  - Sleeps on MQTT until a camera reports lsc/<id>/motion = ON
  - Records browser-playable H.264 + AAC .mp4 clips on motion (stopping cleanly on OFF)
  - Runs local ONNX YOLO models (objects + optional fire/smoke) on motion snapshots
  - Publishes Home Assistant MQTT auto-discovery entities attached to each camera device
  - Automatically prunes recordings older than RETENTION_DAYS
"""

from __future__ import annotations

import ast
import io
import json
import logging
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

import numpy as np
import paho.mqtt.client as mqtt
from PIL import Image, ImageDraw

try:
    import onnxruntime as ort
except ImportError:  # Allows recorder-only usage without onnxruntime
    ort = None

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("mqtt_ai_recorder")

# Standard COCO-80 labels (fallback when ONNX metadata has no embedded 'names')
COCO_NAMES: Dict[int, str] = {
    0: "person", 1: "bicycle", 2: "car", 3: "motorcycle", 4: "airplane",
    5: "bus", 6: "train", 7: "truck", 8: "boat", 9: "traffic light",
    10: "fire hydrant", 11: "stop sign", 12: "parking meter", 13: "bench",
    14: "bird", 15: "cat", 16: "dog", 17: "horse", 18: "sheep", 19: "cow",
    20: "elephant", 21: "bear", 22: "zebra", 23: "giraffe", 24: "backpack",
    25: "umbrella", 26: "handbag", 27: "tie", 28: "suitcase", 29: "frisbee",
    30: "skis", 31: "snowboard", 32: "sports ball", 33: "kite",
    34: "baseball bat", 35: "baseball glove", 36: "skateboard",
    37: "surfboard", 38: "tennis racket", 39: "bottle", 40: "wine glass",
    41: "cup", 42: "fork", 43: "knife", 44: "spoon", 45: "bowl",
    46: "banana", 47: "apple", 48: "sandwich", 49: "orange", 50: "broccoli",
    51: "carrot", 52: "hot dog", 53: "pizza", 54: "donut", 55: "cake",
    56: "chair", 57: "couch", 58: "potted plant", 59: "bed",
    60: "dining table", 61: "toilet", 62: "tv", 63: "laptop", 64: "mouse",
    65: "remote", 66: "keyboard", 67: "cell phone", 68: "microwave",
    69: "oven", 70: "toaster", 71: "sink", 72: "refrigerator", 73: "book",
    74: "clock", 75: "vase", 76: "scissors", 77: "teddy bear",
    78: "hair drier", 79: "toothbrush",
}


def env_bool(key: str, default: bool) -> bool:
    v = os.getenv(key)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def env_set(key: str, default: str) -> set[str]:
    raw = os.getenv(key, default)
    return {s.strip().lower() for s in raw.split(",") if s.strip()}


def parse_camera_ips(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in raw.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip() and v.strip():
                out[k.strip()] = v.strip()
    return out


# ---------------------------------------------------------------------------
# ONNX YOLO detector (supports YOLOv8/v11 [1,4+C,N], YOLOv5 [1,N,5+C], NMS [1,N,6])
# ---------------------------------------------------------------------------
@dataclass
class Detection:
    label: str
    conf: float
    x1: float
    y1: float
    x2: float
    y2: float
    is_fire: bool = False


def letterbox(img: Image.Image, target_w: int, target_h: int) -> Tuple[np.ndarray, float, float, float]:
    iw, ih = img.size
    scale = min(target_w / iw, target_h / ih)
    nw, nh = int(round(iw * scale)), int(round(ih * scale))
    pad_x = (target_w - nw) / 2.0
    pad_y = (target_h - nh) / 2.0

    resized = img.resize((nw, nh), Image.Resampling.BILINEAR)
    canvas = Image.new("RGB", (target_w, target_h), (114, 114, 114))
    canvas.paste(resized, (int(pad_x), int(pad_y)))

    arr = np.asarray(canvas, dtype=np.float32) / 255.0
    chw = np.transpose(arr, (2, 0, 1))[None, ...]
    return np.ascontiguousarray(chw), scale, pad_x, pad_y


def nms_boxes(boxes: np.ndarray, scores: np.ndarray, iou_thresh: float = 0.45) -> List[int]:
    if len(boxes) == 0:
        return []
    x1, y1, x2, y2 = boxes[:, 0], boxes[:, 1], boxes[:, 2], boxes[:, 3]
    areas = np.maximum(0.0, x2 - x1) * np.maximum(0.0, y2 - y1)
    order = scores.argsort()[::-1]
    keep: List[int] = []
    while order.size > 0:
        i = int(order[0])
        keep.append(i)
        if order.size == 1:
            break
        rest = order[1:]
        xx1 = np.maximum(x1[i], x1[rest])
        yy1 = np.maximum(y1[i], y1[rest])
        xx2 = np.minimum(x2[i], x2[rest])
        yy2 = np.minimum(y2[i], y2[rest])
        inter = np.maximum(0.0, xx2 - xx1) * np.maximum(0.0, yy2 - yy1)
        iou = inter / (areas[i] + areas[rest] - inter + 1e-6)
        order = rest[iou <= iou_thresh]
    return keep


def parse_yolo_output(
    raw: np.ndarray,
    names: Dict[int, str],
    conf_thresh: float,
    scale: float,
    pad_x: float,
    pad_y: float,
    img_w: int,
    img_h: int,
    allowed: Optional[set[str]] = None,
    is_fire: bool = False,
) -> List[Detection]:
    out = np.squeeze(raw)
    if out.ndim != 2:
        return []

    n_classes = len(names)

    # Case 1: End-to-end exported with built-in NMS: [N, 6] => x1,y1,x2,y2,conf,cls
    if out.shape[1] == 6 and out.shape[0] <= 1000 and out.shape[0] != 4 + n_classes:
        # Distinguish from [N, 4+2] raw 2-class output by checking column 5 is integer class IDs
        is_e2e = (n_classes != 2) or bool(np.allclose(out[:, 5], np.round(out[:, 5])))
        if is_e2e:
            mask = out[:, 4] >= conf_thresh
            rows = out[mask]
            dets: List[Detection] = []
            for r in rows:
                cid = int(round(float(r[5])))
                lbl = names.get(cid, str(cid)).lower()
                if allowed and lbl not in allowed:
                    continue
                x1 = max(0.0, min(img_w, (float(r[0]) - pad_x) / scale))
                y1 = max(0.0, min(img_h, (float(r[1]) - pad_y) / scale))
                x2 = max(0.0, min(img_w, (float(r[2]) - pad_x) / scale))
                y2 = max(0.0, min(img_h, (float(r[3]) - pad_y) / scale))
                dets.append(Detection(lbl, float(r[4]), x1, y1, x2, y2, is_fire=is_fire))
            return dets

    # Case 2: Ultralytics YOLOv8/v11 [4+C, N] or YOLOv5 [N, 5+C]
    if n_classes > 0 and out.shape[0] in (4 + n_classes, 5 + n_classes) and out.shape[1] not in (4 + n_classes, 5 + n_classes):
        out = out.T
    elif out.shape[0] < out.shape[1]:
        out = out.T

    has_obj = (n_classes > 0 and out.shape[1] == 5 + n_classes)

    if has_obj:
        cls_scores = out[:, 5:] * out[:, 4:5]
    else:
        cls_scores = out[:, 4:]

    if cls_scores.shape[1] == 0:
        return []

    cids = np.argmax(cls_scores, axis=1)
    confs = cls_scores[np.arange(len(cls_scores)), cids]
    keep_mask = confs >= conf_thresh
    if not np.any(keep_mask):
        return []

    cx = out[keep_mask, 0]
    cy = out[keep_mask, 1]
    bw = out[keep_mask, 2]
    bh = out[keep_mask, 3]
    confs = confs[keep_mask]
    cids = cids[keep_mask]

    x1 = np.clip((cx - bw / 2.0 - pad_x) / scale, 0, img_w)
    y1 = np.clip((cy - bh / 2.0 - pad_y) / scale, 0, img_h)
    x2 = np.clip((cx + bw / 2.0 - pad_x) / scale, 0, img_w)
    y2 = np.clip((cy + bh / 2.0 - pad_y) / scale, 0, img_h)
    boxes = np.stack([x1, y1, x2, y2], axis=1)

    dets = []
    for cid in np.unique(cids):
        lbl = names.get(int(cid), str(int(cid))).lower()
        if allowed and lbl not in allowed:
            continue
        idx = np.where(cids == cid)[0]
        picked = nms_boxes(boxes[idx], confs[idx])
        for p in picked:
            k = idx[p]
            dets.append(
                Detection(
                    label=lbl,
                    conf=float(confs[k]),
                    x1=float(boxes[k, 0]),
                    y1=float(boxes[k, 1]),
                    x2=float(boxes[k, 2]),
                    y2=float(boxes[k, 3]),
                    is_fire=is_fire,
                )
            )
    dets.sort(key=lambda d: d.conf, reverse=True)
    return dets


class YoloOnnx:
    def __init__(
        self,
        model_path: str,
        default_names: Dict[int, str],
        conf_thresh: float,
        allowed: Optional[set[str]],
        is_fire: bool,
        threads: int = 2,
    ):
        if ort is None:
            raise RuntimeError("onnxruntime is not installed")
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(model_path, sess_options=opts, providers=["CPUExecutionProvider"])
        inp = self.sess.get_inputs()[0]
        self.input_name = inp.name
        shape = inp.shape
        self.in_h = int(shape[2]) if isinstance(shape[2], int) else 640
        self.in_w = int(shape[3]) if isinstance(shape[3], int) else 640
        self.conf_thresh = conf_thresh
        self.allowed = allowed
        self.is_fire = is_fire

        self.names = dict(default_names)
        meta = self.sess.get_modelmeta().custom_metadata_map
        if "names" in meta:
            try:
                parsed = ast.literal_eval(meta["names"])
                if isinstance(parsed, dict):
                    self.names = {int(k): str(v) for k, v in parsed.items()}
                elif isinstance(parsed, list):
                    self.names = {i: str(v) for i, v in enumerate(parsed)}
            except Exception as exc:
                log.warning("Could not parse ONNX metadata names for %s: %s", model_path, exc)
        log.info(
            "Loaded ONNX model %s (%dx%d, %d classes, fire=%s)",
            model_path, self.in_w, self.in_h, len(self.names), is_fire,
        )

    def predict(self, img: Image.Image) -> List[Detection]:
        tensor, scale, pad_x, pad_y = letterbox(img, self.in_w, self.in_h)
        outputs = self.sess.run(None, {self.input_name: tensor})
        return parse_yolo_output(
            outputs[0],
            self.names,
            self.conf_thresh,
            scale,
            pad_x,
            pad_y,
            img.width,
            img.height,
            allowed=self.allowed,
            is_fire=self.is_fire,
        )


def annotate_jpeg(img: Image.Image, dets: List[Detection]) -> bytes:
    out = img.copy()
    draw = ImageDraw.Draw(out)
    for d in dets:
        color = (255, 60, 60) if d.is_fire else (40, 210, 120)
        draw.rectangle([d.x1, d.y1, d.x2, d.y2], outline=color, width=2)
        text = f"{d.label} {int(d.conf * 100)}%"
        ty = max(0.0, d.y1 - 14)
        tw = len(text) * 6 + 6
        draw.rectangle([d.x1, ty, d.x1 + tw, ty + 14], fill=color)
        draw.text((d.x1 + 3, ty + 2), text, fill=(255, 255, 255))
    buf = io.BytesIO()
    out.save(buf, format="JPEG", quality=82)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Per-camera state & service controller
# ---------------------------------------------------------------------------
@dataclass
class CameraState:
    cam_id: str
    ip: str = ""
    motion: bool = False
    smoke_alarm: bool = False
    discovered: bool = False
    proc: Optional[subprocess.Popen] = None
    rec_path: Optional[Path] = None
    fire_streak: int = 0
    last_alarm_ts: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)


class MqttAiRecorder:
    def __init__(self) -> None:
        self.mqtt_host = os.getenv("MQTT_HOST", "127.0.0.1")
        self.mqtt_port = int(os.getenv("MQTT_PORT", "1883"))
        self.mqtt_user = os.getenv("MQTT_USER", "")
        self.mqtt_pass = os.getenv("MQTT_PASS", "")
        self.rtsp_user = os.getenv("RTSP_USER", "")
        self.rtsp_pass = os.getenv("RTSP_PASS", "")
        self.rtsp_path = os.getenv("RTSP_PATH", "main_ch").lstrip("/")

        self.record_enabled = env_bool("RECORD_ENABLED", True)
        self.recordings_dir = Path(os.getenv("RECORDINGS_DIR", "/recordings"))
        self.retention_days = int(os.getenv("RETENTION_DAYS", "14"))
        self.max_record_sec = int(os.getenv("MAX_RECORD_SEC", "300"))
        self.cam_filter = env_set("CAMERA_FILTER", "")
        self.ip_overrides = parse_camera_ips(os.getenv("CAMERA_IPS", ""))

        self.fire_confirm = int(os.getenv("FIRE_CONFIRM_FRAMES", "2"))
        self.fire_alarm_sound = os.getenv("FIRE_ALARM_SOUND", "").strip()
        self.fire_alarm_cooldown = int(os.getenv("FIRE_ALARM_COOLDOWN_SEC", "60"))

        self.models: List[YoloOnnx] = []
        self._load_models()

        self.cameras: Dict[str, CameraState] = {}
        self.cameras_lock = threading.Lock()
        self.infer_lock = threading.Lock()
        self.stop_event = threading.Event()

        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ak_rtsp_ai_recorder")
        if self.mqtt_user:
            self.client.username_pw_set(self.mqtt_user, self.mqtt_pass)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

    def _load_models(self) -> None:
        threads = int(os.getenv("ONNX_THREADS", "2"))
        obj_path = os.getenv("OBJECT_MODEL", "/models/yolo11n.onnx")
        obj_conf = float(os.getenv("OBJECT_CONF", "0.45"))
        watch = env_set("WATCH_CLASSES", "person,car,motorcycle,bicycle,dog,cat")
        if obj_path and Path(obj_path).is_file():
            self.models.append(YoloOnnx(obj_path, COCO_NAMES, obj_conf, watch or None, False, threads))
        else:
            log.info("No object model at %s (skipping object detection)", obj_path)

        fire_path = os.getenv("FIRE_MODEL", "/models/fire.onnx")
        fire_conf = float(os.getenv("FIRE_CONF", "0.40"))
        fire_cls = env_set("FIRE_CLASSES", "fire,smoke,flame")
        if fire_path and Path(fire_path).is_file():
            self.models.append(
                YoloOnnx(fire_path, {0: "fire", 1: "smoke"}, fire_conf, fire_cls or None, True, threads)
            )
        else:
            log.info("No fire model at %s (skipping fire/smoke detection)", fire_path)

    def _get_cam(self, cam_id: str) -> CameraState:
        with self.cameras_lock:
            cam = self.cameras.get(cam_id)
            if cam is None:
                cam = CameraState(cam_id=cam_id, ip=self.ip_overrides.get(cam_id, ""))
                self.cameras[cam_id] = cam
            return cam

    def _publish_discovery(self, cam: CameraState) -> None:
        base = f"lsc/{cam.cam_id}"
        dev = {"ids": [f"lsc_{cam.cam_id}"]}
        entities = [
            ("binary_sensor", "ai_person", {
                "name": "AI Person",
                "dev_cla": "occupancy",
                "ic": "mdi:account-alert",
                "stat_t": f"{base}/ai/person",
                "avty_t": f"{base}/status",
            }),
            ("binary_sensor", "ai_fire", {
                "name": "AI Fire / Smoke",
                "dev_cla": "smoke",
                "ic": "mdi:fire-alert",
                "stat_t": f"{base}/ai/fire",
                "avty_t": f"{base}/status",
            }),
            ("sensor", "ai_objects", {
                "name": "AI Objects",
                "ic": "mdi:eye-outline",
                "stat_t": f"{base}/ai/objects",
                "json_attr_t": f"{base}/ai/attributes",
                "avty_t": f"{base}/status",
            }),
            ("sensor", "ai_last_recording", {
                "name": "Last HA recording",
                "ent_cat": "diagnostic",
                "ic": "mdi:filmstrip",
                "stat_t": f"{base}/ai/last_recording",
                "avty_t": f"{base}/status",
            }),
            ("camera", "ai_snapshot", {
                "name": "AI Detection Snapshot",
                "ic": "mdi:image-filter-center-focus",
                "topic": f"{base}/ai/snapshot",
                "avty_t": f"{base}/status",
            }),
        ]
        for comp, obj, extra in entities:
            payload = {
                "uniq_id": f"lsc_{cam.cam_id}_{obj}",
                "obj_id": f"lsc_{cam.cam_id}_{obj}",
                "dev": dev,
                **extra,
            }
            self.client.publish(
                f"homeassistant/{comp}/lsc_{cam.cam_id}/{obj}/config",
                json.dumps(payload),
                retain=True,
            )
        cam.discovered = True
        log.info("[%s] Published HA MQTT discovery for AI & recorder entities", cam.cam_id)

    def _build_rtsp_url(self, ip: str) -> str:
        if self.rtsp_user and self.rtsp_pass:
            u = quote(self.rtsp_user, safe="")
            p = quote(self.rtsp_pass, safe="")
            return f"rtsp://{u}:{p}@{ip}:554/{self.rtsp_path}"
        return f"rtsp://{ip}:554/{self.rtsp_path}"

    def _start_recording(self, cam: CameraState) -> None:
        if not self.record_enabled:
            return
        with cam.lock:
            if cam.proc is not None and cam.proc.poll() is None:
                return
            ip = self.ip_overrides.get(cam.cam_id) or cam.ip
            if not ip or ip == "?":
                log.warning("[%s] Cannot record: camera IP unknown yet", cam.cam_id)
                return
            now = datetime.now()
            out_dir = self.recordings_dir / cam.cam_id / now.strftime("%Y-%m-%d")
            out_dir.mkdir(parents=True, exist_ok=True)
            out_file = out_dir / now.strftime("%H%M%S.mp4")
            cmd = [
                "ffmpeg", "-hide_banner", "-loglevel", "warning",
                "-rtsp_transport", "tcp",
                "-i", self._build_rtsp_url(ip),
                "-t", str(self.max_record_sec),
                "-c:v", "copy",
                "-c:a", "aac", "-b:a", "32k",
                "-movflags", "+faststart",
                "-y", str(out_file),
            ]
            try:
                cam.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
                cam.rec_path = out_file
                log.info("[%s] Recording started -> %s", cam.cam_id, out_file)
            except Exception as exc:
                log.error("[%s] Failed to launch ffmpeg: %s", cam.cam_id, exc)
                cam.proc = None
                cam.rec_path = None

    def _stop_recording(self, cam: CameraState) -> None:
        with cam.lock:
            proc = cam.proc
            path = cam.rec_path
            cam.proc = None
            cam.rec_path = None
        if proc is None:
            return
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if path and path.exists():
            size = path.stat().st_size
            if size < 4096:
                path.unlink(missing_ok=True)
                log.warning("[%s] Removed empty/short clip %s (%d B)", cam.cam_id, path, size)
            else:
                rel = str(path.relative_to(self.recordings_dir))
                log.info("[%s] Recording saved: %s (%.1f MB)", cam.cam_id, rel, size / (1024 * 1024))
                self.client.publish(f"lsc/{cam.cam_id}/ai/last_recording", rel, retain=True)

    def _run_ai(self, cam: CameraState, jpeg_bytes: bytes) -> None:
        if not self.models:
            return
        t0 = time.monotonic()
        try:
            img = Image.open(io.BytesIO(jpeg_bytes)).convert("RGB")
        except Exception as exc:
            log.warning("[%s] Bad snapshot JPEG: %s", cam.cam_id, exc)
            return

        dets: List[Detection] = []
        with self.infer_lock:
            for model in self.models:
                dets.extend(model.predict(img))

        ms = (time.monotonic() - t0) * 1000.0
        base = f"lsc/{cam.cam_id}"
        labels = sorted({d.label for d in dets})
        has_person = any(d.label == "person" and not d.is_fire for d in dets)
        has_fire_now = any(d.is_fire for d in dets)

        if has_fire_now:
            cam.fire_streak += 1
        else:
            cam.fire_streak = 0
        fire_confirmed = cam.fire_streak >= self.fire_confirm

        self.client.publish(f"{base}/ai/person", "ON" if has_person else "OFF", retain=True)
        self.client.publish(f"{base}/ai/fire", "ON" if fire_confirmed else "OFF", retain=True)
        self.client.publish(f"{base}/ai/objects", ", ".join(labels) if labels else "none", retain=True)
        self.client.publish(
            f"{base}/ai/attributes",
            json.dumps({
                "detections": [{"label": d.label, "confidence": round(d.conf, 3)} for d in dets],
                "inference_ms": round(ms, 1),
            }),
            retain=True,
        )

        if dets:
            annotated = annotate_jpeg(img, dets)
            self.client.publish(f"{base}/ai/snapshot", annotated, retain=True)
            log.info("[%s] AI (%.0f ms): %s", cam.cam_id, ms, ", ".join(f"{d.label}:{d.conf:.2f}" for d in dets))
        else:
            log.debug("[%s] AI (%.0f ms): nothing detected", cam.cam_id, ms)

        if fire_confirmed and self.fire_alarm_sound:
            now = time.monotonic()
            if now - cam.last_alarm_ts >= self.fire_alarm_cooldown:
                cam.last_alarm_ts = now
                log.warning("[%s] Confirmed fire/smoke -> playing '%s'", cam.cam_id, self.fire_alarm_sound)
                self.client.publish(f"{base}/play", self.fire_alarm_sound)

    def _on_connect(self, client, userdata, flags, reason_code, properties) -> None:
        if reason_code != 0:
            log.error("MQTT connect failed: %s", reason_code)
            return
        log.info("Connected to MQTT broker %s:%d", self.mqtt_host, self.mqtt_port)
        client.subscribe("lsc/+/ip")
        client.subscribe("lsc/+/motion")
        client.subscribe("lsc/+/smoke_alarm")
        client.subscribe("lsc/+/snapshot")
        client.subscribe("homeassistant/status")

    def _on_message(self, client, userdata, msg) -> None:
        topic = msg.topic
        if topic == "homeassistant/status":
            if msg.payload.decode("utf-8", "ignore").strip() == "online":
                with self.cameras_lock:
                    cams = list(self.cameras.values())
                for c in cams:
                    self._publish_discovery(c)
            return

        parts = topic.split("/")
        if len(parts) != 3 or parts[0] != "lsc":
            return
        cam_id, key = parts[1], parts[2]
        if self.cam_filter and cam_id.lower() not in self.cam_filter:
            return

        cam = self._get_cam(cam_id)
        if not cam.discovered:
            self._publish_discovery(cam)

        if key == "ip":
            ip = msg.payload.decode("utf-8", "ignore").strip()
            if ip and ip != "?":
                cam.ip = ip
                log.info("[%s] Learned camera IP: %s", cam_id, ip)
        elif key in ("motion", "smoke_alarm"):
            state = msg.payload.decode("utf-8", "ignore").strip().upper() == "ON"
            prev_active = cam.motion or cam.smoke_alarm
            if key == "motion":
                if state != cam.motion:
                    log.info("[%s] Motion %s", cam_id, "ON" if state else "OFF")
                cam.motion = state
            else:
                if state != cam.smoke_alarm:
                    log.warning("[%s] Smoke alarm sound %s", cam_id, "ON" if state else "OFF")
                cam.smoke_alarm = state
            now_active = cam.motion or cam.smoke_alarm
            if now_active and not prev_active:
                threading.Thread(target=self._start_recording, args=(cam,), daemon=True).start()
            elif not now_active and prev_active:
                cam.fire_streak = 0
                self.client.publish(f"lsc/{cam_id}/ai/person", "OFF", retain=True)
                self.client.publish(f"lsc/{cam_id}/ai/fire", "OFF", retain=True)
                self.client.publish(f"lsc/{cam_id}/ai/objects", "none", retain=True)
                threading.Thread(target=self._stop_recording, args=(cam,), daemon=True).start()
        elif key == "snapshot":
            # Only run AI when motion or smoke alarm is active (0% idle CPU on 60 s heartbeats)
            if (cam.motion or cam.smoke_alarm) and self.models and msg.payload:
                threading.Thread(target=self._run_ai, args=(cam, bytes(msg.payload)), daemon=True).start()

    def _cleanup_loop(self) -> None:
        while not self.stop_event.is_set():
            if self.record_enabled and self.retention_days > 0 and self.recordings_dir.exists():
                cutoff = time.time() - self.retention_days * 86400
                removed = 0
                for p in self.recordings_dir.rglob("*.mp4"):
                    try:
                        if p.stat().st_mtime < cutoff:
                            p.unlink()
                            removed += 1
                    except OSError:
                        pass
                for d in sorted(self.recordings_dir.rglob("*"), reverse=True):
                    if d.is_dir():
                        try:
                            d.rmdir()
                        except OSError:
                            pass
                if removed:
                    log.info("Retention cleanup removed %d recordings older than %d days", removed, self.retention_days)
            self.stop_event.wait(3600)

    def run(self) -> None:
        self.recordings_dir.mkdir(parents=True, exist_ok=True)
        threading.Thread(target=self._cleanup_loop, daemon=True).start()

        def handle_sig(signum, frame):
            log.info("Shutting down (signal %d)...", signum)
            self.stop_event.set()
            self.client.disconnect()

        signal.signal(signal.SIGTERM, handle_sig)
        signal.signal(signal.SIGINT, handle_sig)

        self.client.connect(self.mqtt_host, self.mqtt_port, keepalive=60)
        self.client.loop_forever()

        with self.cameras_lock:
            cams = list(self.cameras.values())
        for c in cams:
            self._stop_recording(c)


if __name__ == "__main__":
    MqttAiRecorder().run()
