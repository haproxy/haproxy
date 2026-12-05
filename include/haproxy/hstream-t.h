#ifndef _HAPROXY_HSTREAM_T_H
#define _HAPROXY_HSTREAM_T_H

#include <haproxy/dynbuf-t.h>
#include <haproxy/http-t.h>
#include <haproxy/obj_type-t.h>

/* hastream stream */
struct hstream {
	enum obj_type obj_type;
	struct session *sess;

	struct stconn *sc;
	struct task *task;

	struct buffer req;
	struct buffer res;
	unsigned long long to_write; /* #of response data bytes to write after headers */
	struct buffer_wait buf_wait; /* Wait list for buffer allocation */

	int flags;

	int ka;                      /* .0: keep-alive  .1: forced  .2: http/1.1, .3: was_reused */
	unsigned long long req_size; /* values passed in the URI to override the server's */
	int req_code;
	int res_wait;                /* time to wait before replying in ms */
	int res_time;
	enum http_meth_t req_meth;
	ullong accept_ns;            /* date the stream was created */
	ullong req_eom_ns;           /* date the request was fully received */
	ullong wait_ns;              /* date the response delay started */
	ullong etag;                 /* value of the ETag header (?e=1) */
	long long req_maxbody;       /* request body bytes to receive before responding (?B=), -1 = all */
	ullong body_rcvd;            /* request body bytes received so far */
	ullong body_added;           /* response payload bytes already added so far */
	unsigned int piece_size;     /* payload bytes per piece (?p=), 0 if no limit */
	int next_piece;              /* date of the next piece (?p=), or TICK_ETERNITY */
	int pause_after;             /* time to wait in ms after the response (?P=) */
	int pause_exp;               /* end of this pause, or TICK_ETERNITY */
	long long adv_len;           /* content-length to announce (?b=): <0 real one, 0 none, >0 this value */
};

#endif /* _HAPROXY_HSTREAM_T_H */
