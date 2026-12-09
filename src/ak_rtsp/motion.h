#pragma once
/* Software motion detection on the 640x360 sub VI channel (g_vi_sub_bufs[0]).
 *
 * Samples the luma (Y) plane at ~5 Hz, divides it into a 16x9 grid of 40x40
 * blocks, and compares block means against an adaptive background while
 * rejecting global illumination shifts (AE exposure steps, day/night transitions). */

int  motion_start(void);
void motion_stop(void);

int  motion_is_detected(void);

void motion_set_enabled(int en);
int  motion_get_enabled(void);

void motion_set_sensitivity(int sens); /* 1..100 (default 50) */
int  motion_get_sensitivity(void);

void motion_set_hold_sec(int sec);     /* 3..300 (default 10) */
int  motion_get_hold_sec(void);

/* Temporarily suppress new motion triggers and re-learn background (e.g.
 * during IR LED probe or day/night filter switches). */
void motion_suppress_ms(int ms);
