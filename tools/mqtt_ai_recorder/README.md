# Zero-Idle-CPU MQTT Motion Recorder & ONNX AI Worker

Companion service for `ak_rtsp` cameras designed for low-power mini PCs (keeps idle CPU at 0% so your host stays in deep C-states instead of running 24/7 `ffmpeg` decoding like Frigate).

## How It Works

1. **Idle (0% CPU):** Sleeps on a single MQTT socket subscribed to `lsc/+/ip`, `lsc/+/motion`, and `lsc/+/snapshot`.
2. **On `motion = ON`:**
   - Starts `ffmpeg -rtsp_transport tcp -c:v copy -c:a aac` into `/recordings/<cam_id>/YYYY-MM-DD/HHMMSS.mp4` (browser/mobile-friendly MP4 with `+faststart`) and stops cleanly when `motion = OFF`.
   - Runs local ONNX YOLO inference (~40–80 ms on CPU) on each 3-second JPEG pushed by the camera to `lsc/<id>/snapshot`.
   - Publishes native **Home Assistant MQTT Auto-Discovery** entities directly inside each camera's existing HA device:
     - `binary_sensor` **AI Person**
     - `binary_sensor` **AI Fire / Smoke** (requires 2 consecutive frames by default)
     - `sensor` **AI Objects** (with confidence JSON attributes)
     - `sensor` **Last HA recording**
     - `camera` **AI Detection Snapshot** (JPEG with bounding boxes)
3. **Retention:** Automatically deletes `.mp4` files older than `RETENTION_DAYS` (default 14 days).

## Setup

1. Create `models/` and optionally export/drop ONNX models into it:
   - **Objects (`models/yolo11n.onnx`):**
     ```bash
     pip install ultralytics
     yolo export model=yolo11n.pt format=onnx imgsz=640 simplify=True
     mv yolo11n.onnx models/
     ```
   - **Fire / Smoke (`models/fire.onnx`):** Drop any Ultralytics YOLOv8/YOLO11 fire & smoke `.onnx` model (trained with `fire` / `smoke` classes) into `models/fire.onnx`.
   - Both models are optional — with no models in `models/`, the service still acts as a zero-idle motion-triggered `.mp4` recorder for Home Assistant.
2. Edit [docker-compose.yml](docker-compose.yml):
   - Set `MQTT_HOST` / `MQTT_USER` / `MQTT_PASS` (and `RTSP_USER` / `RTSP_PASS` if enabled on the camera).
   - Mount your Home Assistant media directory (e.g. `/usr/share/hassio/media/camera:/recordings` or `/path/to/ha/media/camera:/recordings`) so recordings appear automatically in Home Assistant's **Media** browser.
3. Start it:
   ```bash
   docker compose up -d --build
   ```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `MQTT_HOST` / `MQTT_PORT` | `127.0.0.1` / `1883` | MQTT broker address |
| `MQTT_USER` / `MQTT_PASS` | *(empty)* | MQTT credentials |
| `RTSP_USER` / `RTSP_PASS` | *(empty)* | Camera RTSP credentials (if configured) |
| `CAMERA_FILTER` | *(all)* | Optional comma-separated camera IDs to handle |
| `CAMERA_IPS` | *(auto)* | Optional `id1=ip1,id2=ip2` override |
| `RECORD_ENABLED` | `true` | Enable motion-triggered MP4 recording |
| `RETENTION_DAYS` | `14` | Auto-delete clips older than N days (`0` = keep forever) |
| `MAX_RECORD_SEC` | `300` | Safety cap per single recording clip |
| `OBJECT_MODEL` / `OBJECT_CONF` | `/models/yolo11n.onnx` / `0.45` | Object YOLO ONNX model path and threshold |
| `WATCH_CLASSES` | `person,car,motorcycle,bicycle,dog,cat` | Comma-separated classes to report |
| `FIRE_MODEL` / `FIRE_CONF` | `/models/fire.onnx` / `0.40` | Fire/smoke YOLO ONNX model path and threshold |
| `FIRE_CONFIRM_FRAMES` | `2` | Consecutive snapshots required before raising `AI Fire / Smoke` |
| `FIRE_ALARM_SOUND` | *(empty)* | Optional camera sound name to play via `lsc/<id>/play` on confirmed fire |
