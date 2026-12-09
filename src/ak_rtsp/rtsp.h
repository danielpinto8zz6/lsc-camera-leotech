#pragma once
#include <stddef.h>
#include <sys/socket.h>

/* Start/stop the background VENC + audio capture & fan-out thread.
 * Feeds the SD recorder and all active RTSP clients concurrently. */
int  rtsp_media_start(void);
void rtsp_media_stop(void);

/* Spawn a detached worker thread to serve an accepted RTSP client (up to
 * MAX_RTSP_CLIENTS concurrently). Takes ownership of client_fd. */
int  rtsp_spawn_client(int client_fd, const struct sockaddr_storage *client_addr,
                       socklen_t addr_len);

int  rtsp_auth_valid_token(const char *s);
void rtsp_set_auth(const char *user, const char *pass);
void rtsp_get_auth(char *user, size_t ucap, char *pass, size_t pcap);
