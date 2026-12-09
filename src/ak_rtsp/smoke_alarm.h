#pragma once
#include <stdint.h>
#include <stddef.h>

/* On-camera acoustic smoke/fire alarm detector (EN 14604 / UL 217 piezo tone).
 *
 * Processes 8 kHz 16-bit mono PCM frames inline from audio_capture_loop using
 * a fixed-point Goertzel filter bank across 2.8-3.6 kHz. Quiet frames skip the
 * filter bank completely (~0.005% CPU idle, <0.2% CPU during loud audio).
 *
 * Requires sustained or pulsing (Temporal-3) narrowband tonal energy at a
 * consistent frequency so speech, music, cars, and garage door motors are
 * rejected while both continuous and T3 smoke alarms trigger within ~1-2.5 s. */

void smoke_alarm_init(void);
void smoke_alarm_feed(const int16_t *samples, size_t n_samples);

int  smoke_alarm_is_detected(void);

void smoke_alarm_set_enabled(int en);
int  smoke_alarm_get_enabled(void);

void smoke_alarm_set_sensitivity(int sens); /* 1..100 (default 50) */
int  smoke_alarm_get_sensitivity(void);

/* Telemetry from the most recent tonal match (helpful when testing with the
 * smoke alarm's physical Test button). */
int  smoke_alarm_last_freq_hz(void);
int  smoke_alarm_last_rms(void);
int  smoke_alarm_last_ratio_pct(void);
