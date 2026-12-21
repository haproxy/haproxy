/*
 * HTTP/3 protocol processing
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation, version 2.1
 * exclusively.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#include <haproxy/h3.h>

#include <import/ist.h>

#include <haproxy/api.h>
#include <haproxy/buf.h>
#include <haproxy/chunk.h>
#include <haproxy/connection.h>
#include <haproxy/counters.h>
#include <haproxy/dynbuf.h>
#include <haproxy/h3_stats.h>
#include <haproxy/http.h>
#include <haproxy/http-hdr-t.h>
#include <haproxy/http_htx.h>
#include <haproxy/htx.h>
#include <haproxy/intops.h>
#include <haproxy/mux_quic.h>
#include <haproxy/pool.h>
#include <haproxy/qcm_http.h>
#include <haproxy/qpack-dec.h>
#include <haproxy/qpack-enc.h>
#include <haproxy/quic_enc.h>
#include <haproxy/quic_fctl.h>
#include <haproxy/quic_frame.h>
#include <haproxy/quic_utils.h>
#include <haproxy/session.h>
#include <haproxy/trace.h>

/* trace source and events */

static const struct trace_event h3_trace_events[] __maybe_unused = {
#define           H3_EV_RX_FRAME      (1ULL <<  0)
	{ .mask = H3_EV_RX_FRAME,     .name = "rx_frame",    .desc = "receipt of any H3 frame" },
#define           H3_EV_RX_DATA       (1ULL <<  1)
	{ .mask = H3_EV_RX_DATA,      .name = "rx_data",     .desc = "receipt of H3 DATA frame" },
#define           H3_EV_RX_HDR        (1ULL <<  2)
	{ .mask = H3_EV_RX_HDR,       .name = "rx_hdr",      .desc = "receipt of H3 HEADERS frame" },
#define           H3_EV_RX_SETTINGS   (1ULL <<  3)
	{ .mask = H3_EV_RX_SETTINGS,  .name = "rx_settings", .desc = "receipt of H3 SETTINGS frame" },
#define           H3_EV_TX_FRAME      (1ULL <<  4)
	{ .mask = H3_EV_TX_FRAME,     .name = "tx_frame",    .desc = "transmission of any H3 frame" },
#define           H3_EV_TX_DATA       (1ULL <<  5)
	{ .mask = H3_EV_TX_DATA,      .name = "tx_data",     .desc = "transmission of H3 DATA frame" },
#define           H3_EV_TX_HDR        (1ULL <<  6)
	{ .mask = H3_EV_TX_HDR,       .name = "tx_hdr",      .desc = "transmission of H3 HEADERS frame" },
#define           H3_EV_TX_SETTINGS   (1ULL <<  7)
	{ .mask = H3_EV_TX_SETTINGS,  .name = "tx_settings", .desc = "transmission of H3 SETTINGS frame" },
#define           H3_EV_H3S_NEW       (1ULL <<  8)
	{ .mask = H3_EV_H3S_NEW,      .name = "h3s_new",     .desc = "new H3 stream" },
#define           H3_EV_H3S_END       (1ULL <<  9)
	{ .mask = H3_EV_H3S_END,      .name = "h3s_end",     .desc = "H3 stream terminated" },
#define           H3_EV_H3C_NEW       (1ULL << 10)
	{ .mask = H3_EV_H3C_NEW,      .name = "h3c_new",     .desc = "new H3 connection" },
#define           H3_EV_H3C_END       (1ULL << 11)
	{ .mask = H3_EV_H3C_END,      .name = "h3c_end",     .desc = "H3 connection terminated" },
#define           H3_EV_STRM_SEND     (1ULL << 12)
	{ .mask = H3_EV_STRM_SEND,    .name = "strm_send",   .desc = "sending data for stream" },
	{ }
};

#if defined(USE_TRACE)

static void h3_trace(enum trace_level level, uint64_t mask,
                     const struct trace_source *src,
                     const struct ist where, const struct ist func,
                     const void *a1, const void *a2, const void *a3, const void *a4);

static const struct name_desc h3_trace_lockon_args[4] = {
	/* arg1 */ { /* already used by the connection */ },
	/* arg2 */ { .name="qcs", .desc="QUIC stream" },
	/* arg3 */ { },
	/* arg4 */ { }
};

static const struct name_desc h3_trace_decoding[] = {
#define H3_VERB_CLEAN    1
	{ .name="clean",    .desc="only user-friendly stuff, generally suitable for level \"user\"" },
#define H3_VERB_MINIMAL  2
	{ .name="minimal",  .desc="report only qcc/qcs state and flags, no real decoding" },
#define H3_VERB_SIMPLE   3
	{ .name="simple",   .desc="add request/response status line or frame info when available" },
#define H3_VERB_ADVANCED 4
	{ .name="advanced", .desc="add header fields or frame decoding when available" },
	{ /* end */ }
};

struct trace_source trace_h3 = {
	.name = IST("h3"),
	.desc = "HTTP/3 transcoder",
	.arg_def = TRC_ARG1_CONN,  /* TRACE()'s first argument is always a connection */
	.default_cb = h3_trace,
	.known_events = h3_trace_events,
	.lockon_args = h3_trace_lockon_args,
	.decoding = h3_trace_decoding,
	.report_events = ~0,  /* report everything by default */
};

#define TRACE_SOURCE    &trace_h3
INITCALL1(STG_REGISTER, trace_register_source, TRACE_SOURCE);

#endif /* USE_TRACE */

#if defined(DEBUG_H3)
#define h3_debug_printf fprintf
#define h3_debug_hexdump debug_hexdump
#else
#define h3_debug_printf(...) do { } while (0)
#define h3_debug_hexdump(...) do { } while (0)
#endif

#define H3_CF_SETTINGS_SENT     0x00000001  /* SETTINGS frame already sent on local control stream */
#define H3_CF_SETTINGS_RECV     0x00000002  /* SETTINGS frame already received on remote control stream */
#define H3_CF_UNI_CTRL_SET      0x00000004  /* Remote H3 Control stream opened */
#define H3_CF_UNI_QPACK_DEC_SET 0x00000008  /* Remote QPACK decoder stream opened */
#define H3_CF_UNI_QPACK_ENC_SET 0x00000010  /* Remote QPACK encoder stream opened */
#define H3_CF_GOAWAY_SENT       0x00000020  /* GOAWAY sent on local control stream */
#define H3_CF_GOAWAY_RECV       0x00000040  /* GOAWAY received from the peer */

/* Default settings */
static uint64_t h3_settings_qpack_max_table_capacity = 0;
static uint64_t h3_settings_qpack_blocked_streams = 4096;
static uint64_t h3_settings_max_field_section_size = QUIC_VARINT_8_BYTE_MAX; /* Unlimited */

struct h3c {
	struct qcc *qcc;
	struct qcs *ctrl_strm; /* Control stream */
	int err;
	uint32_t flags;

	/* Settings */
	uint64_t qpack_max_table_capacity;
	uint64_t qpack_blocked_streams;
	uint64_t max_field_section_size;

	uint64_t id_shut_l; /* GOAWAY ID locally emitted */
	uint64_t id_shut_r; /* GOAWAY ID emitted by the peer */

	const struct http_hdng_prf *hdng_prf; /* hardening profile for the connection, always set */
	struct buffer_wait buf_wait; /* wait list for buffer allocations */
	/* Stats counters */
	struct h3_counters *prx_counters;
};

DECLARE_STATIC_TYPED_POOL(pool_head_h3c, "h3c", struct h3c);

#define H3_SF_UNI_INIT     0x00000001  /* stream type not parsed for unidirectional stream */
#define H3_SF_UNI_NO_H3    0x00000002  /* unidirectional stream does not carry H3 frames */
#define H3_SF_HAVE_CLEN    0x00000004  /* content-length header is present; relevant either for request or response depending on the side of the connection */
#define H3_SF_SENT_INTERIM 0x00000008  /* last response sent is 1xx interim. Used on FE side only. */
#define H3_SF_RECV_INTERIM 0x00000010  /* last response sent is 1xx interim. Used on BE side only. */
#define H3_SF_BODYLESS_RSP 0x00000020  /* HTTP response defined as not having any content */

struct h3s {
	struct h3c *h3c;

	enum h3s_t type;
	enum h3s_st_req st_req; /* only used for request streams */
	uint64_t demux_frame_len;  /* current parser frame remaining content to read */
	uint64_t demux_frame_type; /* current parser frame type */

	unsigned long long body_len; /* known request body length from content-length header if present */
	unsigned long long data_len; /* total length of all parsed DATA */

	struct http_hdng_chk hdng_chk;

	int flags;
	int err; /* used for stream reset */
};

DECLARE_STATIC_TYPED_POOL(pool_head_h3s, "h3s", struct h3s);

/* Initialize an uni-stream <qcs> by reading its type from <b>.
 *
 * Returns the count of consumed bytes or a negative error code.
 */
static ssize_t h3_init_uni_stream(struct h3c *h3c, struct qcs *qcs,
                                  struct buffer *b)
{
	/* decode unidirectional stream type */
	struct h3s *h3s = qcs->ctx;
	uint64_t type;
	size_t len = 0, ret;

	TRACE_ENTER(H3_EV_H3S_NEW, qcs->qcc->conn, qcs);

	/* Function reserved to uni streams. Must be called only once per stream instance. */
	BUG_ON(!quic_stream_is_uni(qcs->id) || h3s->flags & H3_SF_UNI_INIT);

	ret = b_quic_dec_int(&type, b, &len);
	if (!ret) {
		/* not enough data to decode uni stream type, retry later */
		TRACE_DATA("cannot decode uni stream type due to incomplete data", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
		goto out;
	}

	switch (type) {
	case H3_UNI_S_T_CTRL:
		if (h3c->flags & H3_CF_UNI_CTRL_SET) {
			TRACE_ERROR("duplicated control stream", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_STREAM_CREATION_ERROR, 1,
			              muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}
		h3c->flags |= H3_CF_UNI_CTRL_SET;
		h3s->type = H3S_T_CTRL;
		break;

	case H3_UNI_S_T_PUSH:
		if (!conn_is_back(qcs->qcc->conn)) {
			/* RFC 9114 6.2.2. Push Streams
			 *
			 * Only servers can push; if a server receives a client-initiated push
			 * stream, this MUST be treated as a connection error of type
			 * H3_STREAM_CREATION_ERROR.
			 */
			TRACE_ERROR("reject push from client", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_STREAM_CREATION_ERROR, 1,
			              muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}
		else {
			/* RFC 9114 4.6. Server Push
			 *
			 * A client MUST treat receipt of a push stream as a connection
			 * error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
			 * when the stream references a push ID that is greater than the maximum
			 * push ID.
			 */
			TRACE_ERROR("reject push from server outside of MAX_PUSH_ID", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_ID_ERROR, 1,
			              muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}
		break;

	case H3_UNI_S_T_QPACK_DEC:
		if (h3c->flags & H3_CF_UNI_QPACK_DEC_SET) {
			TRACE_ERROR("duplicated qpack decoder stream", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_STREAM_CREATION_ERROR, 1,
			              muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}
		h3c->flags |= H3_CF_UNI_QPACK_DEC_SET;
		h3s->type = H3S_T_QPACK_DEC;
		h3s->flags |= H3_SF_UNI_NO_H3;
		break;

	case H3_UNI_S_T_QPACK_ENC:
		if (h3c->flags & H3_CF_UNI_QPACK_ENC_SET) {
			TRACE_ERROR("duplicated qpack encoder stream", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_STREAM_CREATION_ERROR, 1,
			              muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}
		h3c->flags |= H3_CF_UNI_QPACK_ENC_SET;
		h3s->type = H3S_T_QPACK_ENC;
		h3s->flags |= H3_SF_UNI_NO_H3;
		break;

	default:
		/* RFC 9114 Section 9. Extensions to HTTP/3
		 *
		 * Implementations MUST abort reading on unidirectional
		 * streams that have unknown or unsupported types.
		 */
		TRACE_STATE("abort reading on unknown uni stream type", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
		qcc_abort_stream_read(qcs, H3_ERR_NO_ERROR);
		h3s->flags |= H3_SF_UNI_NO_H3;
		h3s->type = H3S_T_UNKNOWN;
		break;
	}

	h3s->flags |= H3_SF_UNI_INIT;

 out:
	TRACE_LEAVE(H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
	return len;

 err:
	TRACE_DEVEL("leaving on error", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
	return -1;
}

/* Parse a buffer <b> for a <qcs> uni-stream which does not contains H3 frames.
 * This may be used for QPACK encoder/decoder streams for example. <fin> is set
 * if this is the last frame of the stream.
 *
 * Returns the number of consumed bytes or a negative error code.
 */
static ssize_t h3_parse_uni_stream_no_h3(struct qcs *qcs, struct buffer *b, int fin)
{
	struct h3s *h3s = qcs->ctx;
	int ret = -1;

	/* Function reserved to non-HTTP/3 unidirectional streams. */
	BUG_ON(!quic_stream_is_uni(qcs->id) || !(h3s->flags & H3_SF_UNI_NO_H3));

	switch (h3s->type) {
	case H3S_T_QPACK_DEC:
		ret = qpack_decode_dec(b, fin, qcs);
		break;
	case H3S_T_QPACK_ENC:
		ret = qpack_decode_enc(b, fin, qcs);
		break;
	case H3S_T_UNKNOWN:
		/* Unknown stream read must be aborted as per RFC 9114. */
		BUG_ON(!(qcs->flags & QC_SF_READ_ABORTED) && !qcs_is_close_remote(qcs));
		/* Drain content. */
		ret = b_data(b);
		break;
	default:
		ABORT_NOW();
	}

	return ret;
}

/* Decode a H3 frame header from <rxbuf> buffer. The frame type is stored in
 * <ftype> and length in <flen>.
 *
 * Returns the size of the H3 frame header. Note that the input buffer is not
 * consumed.
 */
static inline size_t h3_decode_frm_header(uint64_t *ftype, uint64_t *flen,
                                          struct buffer *b)
{
	size_t hlen;

	hlen = 0;
	if (!b_quic_dec_int(ftype, b, &hlen) ||
	    !b_quic_dec_int(flen, b, &hlen)) {
		return 0;
	}

	return hlen;
}

/* Check if H3 frame of type <ftype> is valid when received on stream <qcs>.
 *
 * Returns 0 if frame valid, otherwise HTTP/3 error code.
 */
static int h3_check_frame_valid(struct h3c *h3c, struct qcs *qcs, uint64_t ftype)
{
	struct h3s *h3s = qcs->ctx;
	int ret = 0;

	/* Stream type must be known to ensure frame is valid for this stream. */
	BUG_ON(h3s->type == H3S_T_UNKNOWN);

	switch (ftype) {
	case H3_FT_DATA:
		/* cf H3_FT_HEADERS case. */
		if (h3s->type == H3S_T_CTRL ||
		    (h3s->st_req != H3S_ST_REQ_HEADERS && h3s->st_req != H3S_ST_REQ_DATA)) {
			ret = H3_ERR_FRAME_UNEXPECTED;
		}

		break;

	case H3_FT_HEADERS:
		/* RFC 9114 4.1. HTTP Message Framing
		 *
		 *
		 * An HTTP message (request or response) consists of:
		 * 1. the header section, including message control data, sent as a
		 *    single HEADERS frame,
		 * 2. optionally, the content, if present, sent as a series of DATA
		 *    frames, and
		 * 3. optionally, the trailer section, if present, sent as a single
		 *    HEADERS frame.
		 *
		 * [...]
		 *
		 *  Receipt of an invalid sequence of frames MUST be treated as a
		 *  connection error of type H3_FRAME_UNEXPECTED. In particular, a DATA
		 *  frame before any HEADERS frame, or a HEADERS or DATA frame after the
		 *  trailing HEADERS frame, is considered invalid. Other frame types,
		 *  especially unknown frame types, might be permitted subject to their
		 *  own rules; see Section 9.
		 */
		if (h3s->type == H3S_T_CTRL || h3s->st_req == H3S_ST_REQ_TRAILERS)
			ret = H3_ERR_FRAME_UNEXPECTED;
		break;

	case H3_FT_CANCEL_PUSH:
	case H3_FT_GOAWAY:
		/* RFC 9114 7.2.3. CANCEL_PUSH
		 *
		 * A CANCEL_PUSH frame is sent on the control stream. Receiving a
		 * CANCEL_PUSH frame on a stream other than the control stream MUST be
		 * treated as a connection error of type H3_FRAME_UNEXPECTED.
		 */

		/* RFC 9114 7.2.6. GOAWAY
		 *
		 * A client MUST treat a GOAWAY frame on a stream other than the
		 * control stream as a connection error of type H3_FRAME_UNEXPECTED.
		 */

		if (h3s->type != H3S_T_CTRL)
			ret = H3_ERR_FRAME_UNEXPECTED;
		else if (!(h3c->flags & H3_CF_SETTINGS_RECV))
			ret = H3_ERR_MISSING_SETTINGS;
		break;

	case H3_FT_SETTINGS:
		/* RFC 9114 7.2.4. SETTINGS
		 *
		 * A SETTINGS frame MUST be sent as the first frame of
		 * each control stream (see Section 6.2.1) by each peer, and it MUST NOT
		 * be sent subsequently. If an endpoint receives a second SETTINGS frame
		 * on the control stream, the endpoint MUST respond with a connection
		 * error of type H3_FRAME_UNEXPECTED.
		 *
		 * SETTINGS frames MUST NOT be sent on any stream other than the control
		 * stream. If an endpoint receives a SETTINGS frame on a different
		 * stream, the endpoint MUST respond with a connection error of type
		 * H3_FRAME_UNEXPECTED.
		 */
		if (h3s->type != H3S_T_CTRL || h3c->flags & H3_CF_SETTINGS_RECV)
			ret = H3_ERR_FRAME_UNEXPECTED;
		break;

	case H3_FT_PUSH_PROMISE:
		/* RFC 9114 7.2.5. PUSH_PROMISE
		 *
		 * If a PUSH_PROMISE frame is received on the control stream, the client
		 * MUST respond with a connection error of type H3_FRAME_UNEXPECTED.
		 *
		 * A client MUST NOT send a PUSH_PROMISE frame. A server MUST treat the
		 * receipt of a PUSH_PROMISE frame as a connection error of type
		 * H3_FRAME_UNEXPECTED.
		 */
		if (h3s->type == H3S_T_CTRL || !conn_is_back(qcs->qcc->conn))
			ret = H3_ERR_FRAME_UNEXPECTED;
		break;

	case H3_FT_MAX_PUSH_ID:
		/* RFC 9114 7.2.7. MAX_PUSH_ID
		 *
		 * The MAX_PUSH_ID frame is always sent on the control stream. Receipt
		 * of a MAX_PUSH_ID frame on any other stream MUST be treated as a
		 * connection error of type H3_FRAME_UNEXPECTED.
		 *
		 * A server MUST NOT send a MAX_PUSH_ID frame. A client MUST treat the
		 * receipt of a MAX_PUSH_ID frame as a connection error of type
		 * H3_FRAME_UNEXPECTED.
		 */
		if (h3s->type != H3S_T_CTRL || conn_is_back(qcs->qcc->conn))
			ret = H3_ERR_FRAME_UNEXPECTED;
		else if (!(h3c->flags & H3_CF_SETTINGS_RECV))
			ret = H3_ERR_MISSING_SETTINGS;
		break;

	case H3_FT_RESERVED_1:
	case H3_FT_RESERVED_2:
	case H3_FT_RESERVED_3:
	case H3_FT_RESERVED_4:
		/* RFC 9114 7.2.8. Reserved Frame Types
		 *
		 * Frame types that were used in HTTP/2 where there is no corresponding
		 * HTTP/3 frame have also been reserved (Section 11.2.1). These frame
		 * types MUST NOT be sent, and their receipt MUST be treated as a
		 * connection error of type H3_FRAME_UNEXPECTED.
		 */
		ret = H3_ERR_FRAME_UNEXPECTED;
		break;

	default:
		/* RFC 9114 9. Extensions to HTTP/3
		 *
		 * Implementations MUST ignore unknown or unsupported values in all
		 * extensible protocol elements. [...]
		 * However, where a known frame type is required to be in a
		 * specific location, such as the SETTINGS frame as the first frame of
		 * the control stream (see Section 6.2.1), an unknown frame type does
		 * not satisfy that requirement and SHOULD be treated as an error.
		 */
		if (h3s->type == H3S_T_CTRL && !(h3c->flags & H3_CF_SETTINGS_RECV))
			ret = H3_ERR_MISSING_SETTINGS;
		break;
	}

	return ret;
}

/* Returns true if <type> is in the HTTP/3 frame type registry. */
static int h3_frame_is_known(const uint64_t type)
{
	/* Reserved extension frame types of the format 0x1f * N + 0x21 are considered as unknown as well. */
	return type <= H3_FT_RESERVED_4 || type == H3_FT_MAX_PUSH_ID;
}

/* Check from stream <qcs> that length of all DATA frames does not exceed with
 * a previously parsed content-length header. <fin> must be set for the last
 * data of the stream so that length of DATA frames must be equal to the
 * content-length.
 *
 * This must only be called for a stream with H3_SF_HAVE_CLEN flag.
 *
 * Return 0 on valid else non-zero.
 */
static int h3_check_body_size(struct qcs *qcs, int fin)
{
	struct h3s *h3s = qcs->ctx;
	int ret = 0;
	TRACE_ENTER(H3_EV_RX_FRAME, qcs->qcc->conn, qcs);

	/* Reserved for streams with a previously parsed content-length header. */
	BUG_ON(!(h3s->flags & H3_SF_HAVE_CLEN));

	/* RFC 9114 4.1.2. Malformed Requests and Responses
	 *
	 * A request or response that is defined as having content when it
	 * contains a Content-Length header field (Section 8.6 of [HTTP]) is
	 * malformed if the value of the Content-Length header field does not
	 * equal the sum of the DATA frame lengths received. A response that is
	 * defined as never having content, even when a Content-Length is
	 * present, can have a non-zero Content-Length header field even though
	 * no content is included in DATA frames.
	 */
	if (h3s->data_len > h3s->body_len ||
	    (fin && h3s->data_len < h3s->body_len &&
	     (!conn_is_back(qcs->qcc->conn) || !(h3s->flags & H3_SF_BODYLESS_RSP)))) {
		TRACE_ERROR("Content-length does not match DATA frame size", H3_EV_RX_FRAME|H3_EV_RX_DATA, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(qcs->qcc, 1);
		ret = -1;
	}

	TRACE_LEAVE(H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
	return ret;
}

/* Set <auth> authority header to the new value <value> for <qcs> stream. This
 * ensures that value is conformant to the specification. If <auth> is a
 * non-null length string, it ensures that <value> is identical to it.
 *
 * Returns 0 on success else non-zero.
 */
static int h3_set_authority(struct qcs *qcs, struct ist *auth, const struct ist value)
{
	/* RFC 9114 4.3.1. Request Pseudo-Header Fields
	 *
	 * If the :scheme pseudo-header field identifies a scheme that has a
	 * mandatory authority component (including "http" and "https"), the
	 * request MUST contain either an :authority pseudo-header field or a
	 * Host header field. If these fields are present, they MUST NOT be
	 * empty. If both fields are present, they MUST contain the same value.
	 */

	/* Check that if a previous value is set the new value is identical. */
	if (isttest(*auth) && !isteq(*auth, value)) {
		TRACE_ERROR("difference between :authority and host headers", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		return 1;
	}

	/* Check that value is not empty. */
	if (!istlen(value)) {
		TRACE_ERROR("empty :authority/host header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		return 1;
	}

	*auth = value;
	return 0;
}

/* Ensure pseudo-header <h> is valid as it does not contains any invalid character. */
static int _h3_handle_phdr(struct qcs *qcs, const struct http_hdr *h)
{
	/* look for forbidden control characters in the pseudo-header value */
	if (unlikely(http_header_has_forbidden_char(h->v, istptr(h->v)))) {
		TRACE_ERROR("control character present in pseudo-header value", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		goto err;
	}

	return 0;

 err:
	return 1;
}

/* Ensure header <hdr> is valid. */
static int _h3_handle_hdr(struct qcs *qcs, const struct http_hdr *hdr)
{
	const struct ist name = hdr->n;
	const struct ist value = hdr->v;
	int i;

	if (isteq(name, ist("")))
		return 1;

	if (istmatch(name, ist(":"))) {
		TRACE_ERROR("pseudo-header field after fields", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		goto err;
	}

	for (i = 0; i < istlen(name); ++i) {
		const char c = istptr(name)[i];
		if ((uint8_t)(c - 'A') <= 'Z' - 'A' || !HTTP_IS_TOKEN(c)) {
			TRACE_ERROR("invalid characters in field name", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}
		if (c == '_' && http_harden(HTTP_HRD_REJ_USCORE_HDR_NAM)) {
			TRACE_ERROR("hardening rejected underscore in field name", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}
	}

	/* RFC 9114 10.3 Intermediary-Encapsulation Attacks
	 *
	 * While most values that can be encoded will not alter field
	 * parsing, carriage return (ASCII 0x0d), line feed (ASCII 0x0a),
	 * and the null character (ASCII 0x00) might be exploited by an
	 * attacker if they are translated verbatim. Any request or
	 * response that contains a character not permitted in a field
	 * value MUST be treated as malformed
	 */

	/* look for forbidden control characters in the header value */
	if (unlikely(http_header_has_forbidden_char(value, istptr(value)))) {
		TRACE_ERROR("control character present in header value", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		goto err;
	}

	return 0;

 err:
	return 1;
}

/* Remove any leading/trailing HTTP whitespace from <value>. Used to sanitize HTTP header values. */
static struct ist _h3_trim_header(struct ist value)
{
	struct ist v;

	for (v = value; v.len; v.len--) {
		if (unlikely(HTTP_IS_LWS(*v.ptr)))
			v.ptr++;
		else if (!unlikely(HTTP_IS_LWS(v.ptr[v.len - 1])))
			break;
	}

	return v;
}

#if defined(USE_TRACE)

static void _h3_trace_header(const struct ist n, const struct ist v,
                             uint64_t mask, const struct ist trc_loc, const char *func,
                             const struct qcc *qcc, const struct qcs *qcs)
{
	struct ist n_short, v_short;
	const char *c_str __maybe_unused;
	const char *s_str __maybe_unused;

	chunk_reset(&trash);
	c_str = chunk_newstr(&trash);
	if (qcc)
		chunk_appendf(&trash, "qcc=%p(%c)", qcc, (qcc->flags & QC_CF_IS_BACK) ? 'B' : 'F');

	s_str = chunk_newstr(&trash);
	if (qcs)
		chunk_appendf(&trash, " qcs=%p(%llu)", qcs, (ullong)qcs->id);

	n_short = ist2(chunk_newstr(&trash), 0);
	istscpy(&n_short, n, 256);
	trash.data += n_short.len;
	if (n_short.len != n.len)
		chunk_appendf(&trash, " (... +%ld)", (long)(n.len - n_short.len));

	v_short = ist2(chunk_newstr(&trash), 0);
	istscpy(&v_short, v, 1024);
	trash.data += v_short.len;
	if (v_short.len != v.len)
		chunk_appendf(&trash, " (... +%ld)", (long)(v.len - v_short.len));

	TRACE_PRINTF_LOC(TRACE_LEVEL_USER, mask, trc_loc, func,
	                 qcc ? qcc->conn : NULL, qcs, 0, 0, "%s%s %s %s: %s", c_str, s_str,
	                 mask & H3_EV_TX_HDR ? "sndh" : "rcvh",
	                 istptr(n_short), istptr(v_short));
}

/* Output a trace for HTTP/3 header <n>:<v> if tracing is enabled. */
static void h3_trace_header(const struct ist n, const struct ist v,
                            uint64_t mask, const struct ist trc_loc, const char *func,
                            const struct qcc *qcc, const struct qcs *qcs)
{
	if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED &&
	    TRACE_ENABLED(TRACE_LEVEL_USER, mask, qcc ? qcc->conn : 0, qcs, 0, 0))
		_h3_trace_header(n, v, mask, trc_loc, func, qcc, qcs);
}

#else /* USE_TRACE not defined */

/* dummy function */
static inline void h3_trace_header(const struct ist n, const struct ist v,
                                   uint64_t mask, const struct ist trc_loc, const char *func,
                                   const struct qcc *qcc, const struct qcs *qcs)
{
}

#endif /* USE_TRACE */

/* Parse from buffer <buf> a H3 HEADERS frame of length <len>. Data are copied
 * in a local HTX buffer and transfer to the stream connector layer. <fin> must be
 * set if this is the last data to transfer from this stream.
 *
 * Returns the number of consumed bytes or a negative error code. On error
 * either the connection should be closed or the stream reset using codes
 * provided in h3c.err / h3s.err.
 */
static ssize_t h3_req_headers_to_htx(struct qcs *qcs, const struct buffer *buf,
                                     uint64_t len, char fin)
{
	struct h3s *h3s = qcs->ctx;
	struct h3c *h3c = h3s->h3c;
	struct buffer htx_buf = BUF_NULL;
	struct buffer *tmp = get_trash_chunk();
	struct htx *htx = NULL;
	struct htx_sl *sl;
	struct http_hdr list[global.tune.max_http_hdr * 2];
	unsigned int flags = HTX_SL_F_NONE;
	struct ist meth = IST_NULL, path = IST_NULL;
	struct ist scheme = IST_NULL, authority = IST_NULL;
	struct ist uri;
	int host_cnt = 0;
	int hdr_idx, ret;
	int cookie = -1, last_cookie = -1, i;
	int relaxed = !!(h3c->qcc->proxy->options2 & PR_O2_REQBUG_OK);
	int qpack_err;

	/* RFC 9114 4.1.2. Malformed Requests and Responses
	 *
	 * A malformed request or response is one that is an otherwise valid
	 * sequence of frames but is invalid due to:
	 * - the presence of prohibited fields or pseudo-header fields,
	 * - the absence of mandatory pseudo-header fields,
	 * - invalid values for pseudo-header fields,
	 * - pseudo-header fields after fields,
	 * - an invalid sequence of HTTP messages,
	 * - the inclusion of uppercase field names, or
	 * - the inclusion of invalid characters in field names or values.
	 *
	 * [...]
	 *
	 * Intermediaries that process HTTP requests or responses (i.e., any
	 * intermediary not acting as a tunnel) MUST NOT forward a malformed
	 * request or response. Malformed requests or responses that are
	 * detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
	 */

	TRACE_ENTER(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);

	if (!len) {
		/* Reject empty frame as it lacks at least any mandatory pseudo-header. */
		TRACE_ERROR("reject empty HEADERS frame", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	/* TODO support trailer parsing in this function */

	ret = qpack_decode_fs((const unsigned char *)b_head(buf), len, tmp,
	                    list, sizeof(list) / sizeof(list[0]));
	if (ret < 0) {
		TRACE_ERROR("QPACK decoding error", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		if ((qpack_err = qpack_err_decode(ret)) >= 0)
			h3c->err = qpack_err;
		len = -1;
		goto out;
	}

#if defined(USE_TRACE)
	if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED &&
	    TRACE_ENABLED(TRACE_LEVEL_USER, H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, 0, 0, 0)) {
		for (i = 0; list[i].n.len; ++i)
			h3_trace_header(list[i].n, list[i].v, H3_EV_RX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);
	}
#endif

	if (!b_alloc(&htx_buf, DB_SE_RX)) {
		TRACE_ERROR("HTX buffer alloc failure", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		len = -1;
		goto out;
	}
	BUG_ON(!b_size(&htx_buf)); /* TODO */
	htx = htx_from_buf(&htx_buf);

	/* first treat pseudo-header to build the start line */
	hdr_idx = 0;
	while (1) {
		/* RFC 9114 4.3. HTTP Control Data
		 *
		 * Endpoints MUST treat a request or response that contains
		 * undefined or invalid pseudo-header fields as malformed.
		 *
		 * All pseudo-header fields MUST appear in the header section before
		 * regular header fields. Any request or response that contains a
		 * pseudo-header field that appears in a header section after a regular
		 * header field MUST be treated as malformed.
		 */

		/* Stop at first non pseudo-header. */
		if (!istmatch(list[hdr_idx].n, ist(":")))
			break;

		/* RFC 9114 10.3 Intermediary-Encapsulation Attacks
		 *
		 * While most values that can be encoded will not alter field
		 * parsing, carriage return (ASCII 0x0d), line feed (ASCII 0x0a),
		 * and the null character (ASCII 0x00) might be exploited by an
		 * attacker if they are translated verbatim. Any request or
		 * response that contains a character not permitted in a field
		 * value MUST be treated as malformed
		 */

		if (_h3_handle_phdr(qcs, &list[hdr_idx])) {
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		/* pseudo-header. Malformed name with uppercase character or
		 * invalid token will be rejected in the else clause.
		 */
		if (isteq(list[hdr_idx].n, ist(":method"))) {
			if (isttest(meth)) {
				TRACE_ERROR("duplicated method pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			if (!istlen(list[hdr_idx].v) || http_method_has_forbidden_char(list[hdr_idx].v)) {
				TRACE_ERROR("invalid method pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			meth = list[hdr_idx].v;
		}
		else if (isteq(list[hdr_idx].n, ist(":path"))) {
			if (isttest(path)) {
				TRACE_ERROR("duplicated path pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			if (!(relaxed && (global.acc_hreq_vio & (1U << HTTP_VIO_URL_FRAG)))) { /* !fragment-in-url */
				/* we need to reject any control chars or '#' from the path,
				 * unless option accept-unsafe-violations-in-http-request is set.
				 */
				const char *ctl = ist_find_range(list[hdr_idx].v, 0, '#');
				if (unlikely(ctl) && http_path_has_forbidden_char(list[hdr_idx].v, ctl)) {
					TRACE_ERROR("forbidden character in ':path' pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
					h3s->err = H3_ERR_MESSAGE_ERROR;
					qcc_report_glitch(h3c->qcc, 1);
					len = -1;
					goto out;
				}
			}

			path = list[hdr_idx].v;
		}
		else if (isteq(list[hdr_idx].n, ist(":scheme"))) {
			if (isttest(scheme)) {
				/* duplicated pseudo-header */
				TRACE_ERROR("duplicated scheme pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			flags |= HTX_SL_F_HAS_SCHM;
			if (isteqi(list[hdr_idx].v, ist("http")))
				flags |= HTX_SL_F_SCHM_HTTP;
			else if (isteqi(list[hdr_idx].v, ist("https")))
				flags |= HTX_SL_F_SCHM_HTTPS;
			else if (!http_validate_scheme(list[hdr_idx].v)) {
				TRACE_ERROR("invalid scheme pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			scheme = list[hdr_idx].v;
		}
		else if (isteq(list[hdr_idx].n, ist(":authority"))) {
			if (isttest(authority)) {
				TRACE_ERROR("duplicated authority pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			if (h3_set_authority(qcs, &authority, list[hdr_idx].v)) {
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}
		}
		else {
			TRACE_ERROR("unknown pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		++hdr_idx;
	}

	if (!istmatch(meth, ist("CONNECT"))) {
		/* RFC 9114 4.3.1. Request Pseudo-Header Fields
		 *
		 * All HTTP/3 requests MUST include exactly one value for the :method,
		 * :scheme, and :path pseudo-header fields, unless the request is a
		 * CONNECT request; see Section 4.4.
		 */
		if (!isttest(meth) || !isttest(scheme) || !isttest(path)) {
			TRACE_ERROR("missing mandatory pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}
	}
	else {
		h3s->err = H3_ERR_REQUEST_REJECTED;
		len = -1;
		goto out;
	}

	flags |= HTX_SL_F_VER_11;
	flags |= HTX_SL_F_XFER_LEN;

	/* RFC 9114 4.3.1. Request Pseudo-Header Fields
	 *
	 * This pseudo-header field MUST NOT be empty for "http" or "https"
	 * URIs; "http" or "https" URIs that do not contain a path component
	 * MUST include a value of / (ASCII 0x2f). An OPTIONS request that
	 * does not include a path component includes the value * (ASCII
	 * 0x2a) for the :path pseudo-header field; see Section 7.1 of
	 * [HTTP].
	 */

	/* HAProxy only works with HTTP(S)-like schemes, always check path no
	 * matter what the value of :scheme is. Reject empty paths or value not
	 * started with '/' or '*'. This is important to prevent any issues
	 * related to URI concatenation.
	 */
	if (!istlen(path) ||
	    (istptr(path)[0] != '/' && !isteq(path, ist("*")))) {
		TRACE_ERROR("invalid ':path' pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	/* We're going to concatenate :authority with :path to form a URI. Some
	 * characters must absolutely be avoided in :authority to make sure not
	 * to result in a broken concatenation. See the following links for a
	 * discussion on this topic:
	 *   https://github.com/httpwg/http2-spec/pull/936
	 *   https://github.com/haproxy/haproxy/issues/2941
	 */
	if (http_authority_has_forbidden_char(authority)) {
		TRACE_ERROR("invalid character in authority", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	if (!istlen(scheme)) {
		/* No scheme (CONNECT), use :authority only. */
		uri = authority;
		flags |= HTX_SL_F_HAS_AUTHORITY;
	}
	else if (isttest(authority)) {
		/* Use absolute URI form as :authority is present. */
		uri = ist2bin(trash.area, scheme);
		istcat(&uri, ist("://"), trash.size);
		istcat(&uri, authority, trash.size);
		if (!isteq(path, ist("*")))
			istcat(&uri, path, trash.size);

		flags |= HTX_SL_F_HAS_AUTHORITY;
		if (flags & (HTX_SL_F_SCHM_HTTP|HTX_SL_F_SCHM_HTTPS)) {
			/* we don't know if it was originally an absolute or a
			 * relative request because newer versions of HTTP use
			 * the absolute URI format by default, which we call
			 * the normalized URI format internally. This is the
			 * strongly recommended way of sending a request for
			 * a regular client, so we cannot distinguish this
			 * from a request intended for a proxy. For other
			 * schemes however there is no doubt.
			 */
			flags |= HTX_SL_F_NORMALIZED_URI;
		}
	}
	else {
		/* Use origin URI form. */
		uri = path;
	}

	/* Ensure that final URI does not contains LWS nor CTL characters. */
	for (i = 0; i < uri.len; i++) {
		unsigned char c = istptr(uri)[i];
		if (HTTP_IS_LWS(c) || HTTP_IS_CTL(c)) {
			TRACE_ERROR("invalid character in path", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}
	}

	sl = htx_add_stline(htx, HTX_BLK_REQ_SL, flags, meth, uri, ist("HTTP/3.0"));
	if (!sl) {
		len = -1;
		goto out;
	}

	if (fin)
		sl->flags |= HTX_SL_F_BODYLESS;

	sl->info.req.meth = find_http_meth(meth.ptr, meth.len);

	/* reject-advanced-methods allows to reject methods that are not among:
	 * HEAD/GET/POST/PUT/OPTIONS/DELETE/PATCH/QUERY.
	 */
	if (unlikely(sl->info.req.meth == HTTP_METH_CONNECT ||
	             sl->info.req.meth == HTTP_METH_TRACE ||
	             (sl->info.req.meth == HTTP_METH_OTHER &&
	              (meth.len != 5 || (memcmp(meth.ptr, "PATCH", 5) != 0 && memcmp(meth.ptr, "QUERY", 5) != 0)))) &&
	    http_harden(HTTP_HRD_REJ_ADV_METH)) {
		TRACE_ERROR("hardening rejected advanced method", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_REQUEST_REJECTED;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	/* reject-unexpected-request-payload: reject payload on methods which
	 * don't have defined semantics for this.
	 */
	if (!fin &&
	    (sl->info.req.meth == HTTP_METH_GET     || sl->info.req.meth == HTTP_METH_HEAD    ||
	     sl->info.req.meth == HTTP_METH_DELETE  || sl->info.req.meth == HTTP_METH_OPTIONS ||
	     sl->info.req.meth == HTTP_METH_CONNECT || sl->info.req.meth == HTTP_METH_TRACE)  &&
	    http_harden(HTTP_HRD_REJ_UNEXP_REQ_PLD)) {
		TRACE_ERROR("hardening rejected unexpected payload for method", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_REQUEST_REJECTED;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	if (isttest(authority)) {
		if (!htx_add_header(htx, ist("host"), authority)) {
			len = -1;
			goto out;
		}
	}

	/* now treat standard headers */
	while (1) {
		if (isteq(list[hdr_idx].n, ist("")))
			break;

		if (_h3_handle_hdr(qcs, &list[hdr_idx])) {
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		/* we may have to delete headers with underscores in their
		 * names. These ones are already marked as found when not
		 * rejected so we can avoid a costly lookup in normal times.
		 */
		if (unlikely(http_hdng_chk.found & HTTP_HRD_REJ_USCORE_HDR_NAM) &&
		    istlen(istfind(list[hdr_idx].n, '_')) && http_harden(HTTP_HRD_DEL_USCORE_HDR_NAM)) {
			/* skip it, so it won't be added */
			++hdr_idx;
			continue;
		}

		/* we may have to delete unregistered header names (X-) */
		if (unlikely((http_hdng_chk.rules & HTTP_HRD_DEL_UNREG_HDR) &&
			     (list[hdr_idx].n.len > 1 && list[hdr_idx].n.ptr[1] == '-' &&
			      (list[hdr_idx].n.ptr[0] == 'x' || list[hdr_idx].n.ptr[0] == 'X'))) &&
		    http_harden(HTTP_HRD_DEL_UNREG_HDR)) {
			/* skip it, so it won't be added */
			++hdr_idx;
			continue;
		}

		if (isteq(list[hdr_idx].n, ist("host"))) {
			struct ist prev_auth = authority;

			host_cnt++;
			if (http_authority_has_forbidden_char(list[hdr_idx].v) ||
			    h3_set_authority(qcs, &authority, list[hdr_idx].v)) {
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			if (isttest(prev_auth)) {
				/* skip duplicate Host header */
				/* TODO: need to check if it matches the previous one */
				/* check hardening, but don't count :authority as a dup */
				if (host_cnt > 1 && http_harden(HTTP_HRD_REJ_DUP_HOST_HDR)) {
					h3s->err = H3_ERR_MESSAGE_ERROR;
					qcc_report_glitch(h3c->qcc, 1);
					len = -1;
					goto out;
				}

				++hdr_idx;
				continue;
			}
		}
		else if (isteq(list[hdr_idx].n, ist("cookie"))) {
			http_cookie_register(list, hdr_idx, &cookie, &last_cookie);
			++hdr_idx;
			continue;
		}
		else if (isteq(list[hdr_idx].n, ist("content-length"))) {
			ret = http_parse_cont_len_header(&list[hdr_idx].v,
			                                 &h3s->body_len,
			                                 h3s->flags & H3_SF_HAVE_CLEN);
			if (ret < 0) {
				TRACE_ERROR("invalid content-length", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}
			else if (!ret) {
				/* Skip duplicated value. */
				++hdr_idx;
				continue;
			}

			h3s->flags |= H3_SF_HAVE_CLEN;
			sl->flags |= HTX_SL_F_CLEN;
			/* This will fail if current frame is the last one and
			 * content-length is not null.
			 */
			if (h3_check_body_size(qcs, fin)) {
				len = -1;
				goto out;
			}
		}
		else if (isteq(list[hdr_idx].n, ist("connection")) ||
		         isteq(list[hdr_idx].n, ist("proxy-connection")) ||
		         isteq(list[hdr_idx].n, ist("keep-alive")) ||
			 isteq(list[hdr_idx].n, ist("upgrade")) ||
		         isteq(list[hdr_idx].n, ist("transfer-encoding"))) {
			/* RFC 9114 4.2. HTTP Fields
		         *
		         * HTTP/3 does not use the Connection header field to indicate
		         * connection-specific fields; in this protocol, connection-
		         * specific metadata is conveyed by other means. An endpoint
		         * MUST NOT generate an HTTP/3 field section containing
		         * connection-specific fields; any message containing
		         * connection-specific fields MUST be treated as malformed.
		         */
			TRACE_ERROR("invalid connection header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}
		else if (isteq(list[hdr_idx].n, ist("te")) &&
		         !isteq(list[hdr_idx].v, ist("trailers"))) {
			/* RFC 9114 4.2. HTTP Fields
			 *
			 * The only exception to this is the TE header field, which MAY
			 * be present in an HTTP/3 request header; when it is, it MUST
			 * NOT contain any value other than "trailers".
			 */
			TRACE_ERROR("invalid te header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		if (!htx_add_header(htx, list[hdr_idx].n, _h3_trim_header(list[hdr_idx].v))) {
			len = -1;
			goto out;
		}
		++hdr_idx;
	}

	/* RFC 9114 4.3.1. Request Pseudo-Header Fields
	 *
	 * If the :scheme pseudo-header field identifies a scheme that has a
	 * mandatory authority component (including "http" and "https"), the
	 * request MUST contain either an :authority pseudo-header field or a
	 * Host header field.
	 */
	if (!isttest(authority)) {
		TRACE_ERROR("missing mandatory pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	if (cookie >= 0) {
		if (http_cookie_merge(htx, list, cookie)) {
			len = -1;
			goto out;
		}
	}

	/* Check the number of blocks against "tune.http.maxhdr" value before adding EOH block */
	if (htx_nbblks(htx) > global.tune.max_http_hdr) {
		len = -1;
		goto out;
	}

	if (!htx_add_endof(htx, HTX_BLK_EOH)) {
		len = -1;
		goto out;
	}

	if (fin)
		htx_set_eom(htx);

	/* Check that at least reserved space remains after headers decoding. */
	if (htx_free_space(htx) < global.tune.maxrewrite) {
		/* TODO should be a stream level error instead of a connection one. */
		len = -1;
		goto out;
	}

	htx_to_buf(htx, &htx_buf);
	htx = NULL;

	if (qcs_attach_sc(qcs, &htx_buf, fin)) {
		len = -1;
		goto out;
	}

 out:
	/* HTX may be non NULL if error before previous htx_to_buf(). */
	if (htx)
		htx_to_buf(htx, &htx_buf);

	/* Buffer is transferred to the stream connector and set to NULL except
	 * on stream creation error or QCS already fully closed.
	 */
	if (b_size(&htx_buf)) {
		b_free(&htx_buf);
		offer_buffers(NULL, 1);
	}

	TRACE_LEAVE(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
	return len;
}

/* Parse from <buf> a H3 response HEADERS frame of length <len>. Data is
 * transcoded into HTX buffer of <qcs> stream. <fin> must be set if this is the
 * last data to transfer for this stream.
 *
 * If the response handled was an interim one (1xx code), H3_SF_RECV_INTERIM
 * flag will be set on h3 stream instance.
 *
 * Returns the number of consumed bytes or a negative error code.
 */
static ssize_t h3_resp_headers_to_htx(struct qcs *qcs, const struct buffer *buf,
                                      uint64_t len, char fin)
{
	struct h3s *h3s = qcs->ctx;
	struct h3c *h3c = h3s->h3c;
	struct buffer *appbuf = NULL;
	struct buffer *tmp = get_trash_chunk();
	struct htx *htx = NULL;
	struct htx_sl *sl;
	uint32_t data_ofs = 0; /* used to rollback on error */
	struct http_hdr list[global.tune.max_http_hdr * 2];
	unsigned int flags = HTX_SL_F_NONE;
	struct ist status = IST_NULL;
	unsigned char h, t, u;
	int hdr_idx, ret;
	int qpack_err;

	/* RFC 9114 4.1.2. Malformed Requests and Responses
	 *
	 * A malformed request or response is one that is an otherwise valid
	 * sequence of frames but is invalid due to:
	 * - the presence of prohibited fields or pseudo-header fields,
	 * - the absence of mandatory pseudo-header fields,
	 * - invalid values for pseudo-header fields,
	 * - pseudo-header fields after fields,
	 * - an invalid sequence of HTTP messages,
	 * - the inclusion of uppercase field names, or
	 * - the inclusion of invalid characters in field names or values.
	 *
	 * [...]
	 *
	 * Intermediaries that process HTTP requests or responses (i.e., any
	 * intermediary not acting as a tunnel) MUST NOT forward a malformed
	 * request or response. Malformed requests or responses that are
	 * detected MUST be treated as a stream error of type H3_MESSAGE_ERROR.
	 */

	TRACE_ENTER(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);

	if (!len) {
		/* Reject empty frame as it lacks at least any mandatory pseudo-header. */
		TRACE_ERROR("reject empty HEADERS frame", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	ret = qpack_decode_fs((const unsigned char *)b_head(buf), len, tmp,
	                    list, sizeof(list) / sizeof(list[0]));
	if (ret < 0) {
		TRACE_ERROR("QPACK decoding error", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		if ((qpack_err = qpack_err_decode(ret)) >= 0)
			h3c->err = qpack_err;
		len = -1;
		goto out;
	}

#if defined(USE_TRACE)
	if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED &&
	    TRACE_ENABLED(TRACE_LEVEL_USER, H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, 0, 0, 0)) {
		int i;
		for (i = 0; list[i].n.len; ++i)
			h3_trace_header(list[i].n, list[i].v, H3_EV_RX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);
	}
#endif

	if (!(appbuf = qcc_get_stream_rxbuf(qcs))) {
		TRACE_ERROR("buffer alloc failure", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		len = -1;
		goto out;
	}
	BUG_ON(!b_size(appbuf)); /* TODO */
	htx = htx_from_buf(appbuf);
	data_ofs = htx->data;
	/* Only handle one HEADERS frame at a time. Thus if HTX buffer is too
	 * small, it happens solely from a single frame and the only option is
	 * to close the stream.
	 */
	if (!htx_is_empty(htx)) {
		qcs->flags |= QC_SF_DEM_FULL;
		len = 0;
		goto out;
	}

	/* first treat pseudo-header to build the start line */
	hdr_idx = 0;
	while (1) {
		/* RFC 9114 4.3. HTTP Control Data
		 *
		 * Endpoints MUST treat a request or response that contains
		 * undefined or invalid pseudo-header fields as malformed.
		 *
		 * All pseudo-header fields MUST appear in the header section before
		 * regular header fields. Any request or response that contains a
		 * pseudo-header field that appears in a header section after a regular
		 * header field MUST be treated as malformed.
		 */

		/* Stop at first non pseudo-header. */
		if (!istmatch(list[hdr_idx].n, ist(":")))
			break;

		/* RFC 9114 10.3 Intermediary-Encapsulation Attacks
		 *
		 * While most values that can be encoded will not alter field
		 * parsing, carriage return (ASCII 0x0d), line feed (ASCII 0x0a),
		 * and the null character (ASCII 0x00) might be exploited by an
		 * attacker if they are translated verbatim. Any request or
		 * response that contains a character not permitted in a field
		 * value MUST be treated as malformed
		 */

		if (_h3_handle_phdr(qcs, &list[hdr_idx])) {
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		/* pseudo-header. Malformed name with uppercase character or
		 * invalid token will be rejected in the else clause.
		 */
		if (isteq(list[hdr_idx].n, ist(":status"))) {
			if (isttest(status)) {
				TRACE_ERROR("duplicated status pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}

			status = list[hdr_idx].v;
		}
		else {
			TRACE_ERROR("unknown pseudo-header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		++hdr_idx;
	}

	flags |= HTX_SL_F_VER_11;
	flags |= HTX_SL_F_XFER_LEN;

	if (istlen(status) != 3) {
		TRACE_ERROR("invalid status code", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(qcs->qcc, 1);
		len = -1;
		goto out;
	}

	h = status.ptr[0] - '0';
	t = status.ptr[1] - '0';
	u = status.ptr[2] - '0';
	if (h > 9 || t > 9 || u > 9) {
		TRACE_ERROR("invalid status code", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(qcs->qcc, 1);
		len = -1;
		goto out;
	}

	/* a final response must follow an interim one */
	if (h == 1 && fin) {
		TRACE_ERROR("interim response ending the stream", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(qcs->qcc, 1);
		len = -1;
		goto out;
	}

	sl = htx_add_stline(htx, HTX_BLK_RES_SL, flags, ist("HTTP/3.0"), status, ist(""));
	if (!sl) {
		TRACE_ERROR("cannot allocate HTX start-line", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		len = -1;
		goto out;
	}

	sl->info.res.status = h * 100 + t * 10 + u;
	if (fin || (sl->info.res.status >= 100 && sl->info.res.status < 200))
		sl->flags |= HTX_SL_F_BODYLESS;
	if (sl->info.res.status == 204 || sl->info.res.status == 304)
		h3s->flags |= H3_SF_BODYLESS_RSP;

	/* now treat standard headers */
	while (1) {
		if (isteq(list[hdr_idx].n, ist("")))
			break;

		if (_h3_handle_hdr(qcs, &list[hdr_idx])) {
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}

		if (isteq(list[hdr_idx].n, ist("connection")) ||
		    isteq(list[hdr_idx].n, ist("proxy-connection")) ||
		    isteq(list[hdr_idx].n, ist("keep-alive")) ||
		    isteq(list[hdr_idx].n, ist("upgrade")) ||
		    isteq(list[hdr_idx].n, ist("transfer-encoding"))) {
			/* forbidden connection-specific fields */
			TRACE_ERROR("invalid connection header", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}
		else if (isteq(list[hdr_idx].n, ist("content-length"))) {
			ret = http_parse_cont_len_header(&list[hdr_idx].v,
			                                 &h3s->body_len,
			                                 h3s->flags & H3_SF_HAVE_CLEN);
			if (ret < 0) {
				TRACE_ERROR("invalid content-length", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
				h3s->err = H3_ERR_MESSAGE_ERROR;
				qcc_report_glitch(h3c->qcc, 1);
				len = -1;
				goto out;
			}
			else if (!ret) {
				/* Skip duplicated value. */
				++hdr_idx;
				continue;
			}

			h3s->flags |= H3_SF_HAVE_CLEN;
			sl->flags |= HTX_SL_F_CLEN;
			/* This will fail if current frame is the last one and
			 * content-length is not null.
			 */
			if (h3_check_body_size(qcs, fin)) {
				len = -1;
				goto out;
			}
		}

		if (!htx_add_header(htx, list[hdr_idx].n, _h3_trim_header(list[hdr_idx].v))) {
			len = -1;
			goto out;
		}
		++hdr_idx;
	}

	/* Check the number of blocks against "tune.http.maxhdr" value before adding EOH block */
	if (htx_nbblks(htx) > global.tune.max_http_hdr) {
		len = -1;
		goto out;
	}

	if (!htx_add_endof(htx, HTX_BLK_EOH)) {
		len = -1;
		goto out;
	}

	if (fin)
		htx_set_eom(htx);

	/* Check that at least reserved space remains after headers decoding. */
	if (htx_free_space(htx) < global.tune.maxrewrite) {
		/* TODO should be a stream level error instead of a connection one. */
		len = -1;
		goto out;
	}

	/* reject-status-out-of-range allows to reject out-of-range statuses */
	if (unlikely(sl->info.res.status < 100 || sl->info.res.status > 599) &&
	    http_harden(HTTP_HRD_REJ_OOR_STATUS)) {
		TRACE_ERROR("hardening rejected out of range status code", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;
	}

	if (sl->info.res.status < 200 || sl->info.res.status == 204) {
		/* these responses must not have a payload */
		if ((h3s->flags & H3_SF_HAVE_CLEN) && h3s->body_len && http_harden(HTTP_HRD_REJ_FORB_PAYLOAD)) {
			TRACE_ERROR("unexpected response payload", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			h3s->err = H3_ERR_MESSAGE_ERROR;
			qcc_report_glitch(h3c->qcc, 1);
			len = -1;
			goto out;
		}
	}

	/* Detect if an interim or final response was handled. */
	if (sl->info.res.status >= 100 && sl->info.res.status < 200) {
		TRACE_USER("receiving interim response", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		BUG_ON(!conn_is_back(qcs->qcc->conn)); /* H3_SF_RECV_INTERIM is BE side only. */
		h3s->flags |= H3_SF_RECV_INTERIM;
	}
	else {
		TRACE_USER("receiving final response", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->flags &= ~H3_SF_RECV_INTERIM;
	}

 out:
	if (appbuf) {
		if ((ssize_t)len < 0) {
			/* Rollback the partial conversion. Note that a pointer on
			 * the tail block cannot be used for this because it encodes
			 * a block position and adding blocks may compact the block
			 * table, so rely on the amount of data that was present
			 * before the conversion instead.
			 */
			htx_truncate(htx, data_ofs);
		}
		htx_to_buf(htx, appbuf);
	}

	TRACE_LEAVE(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
	return len;
}

/* Parse from buffer <buf> a H3 HEADERS frame of length <len> used as trailers.
 * Data are copied in a local HTX buffer and transfer to the stream connector
 * layer. <fin> must be set if this is the last data to transfer from this
 * stream.
 *
 * Returns the number of consumed bytes or a negative error code. On error
 * either the connection should be closed or the stream reset using codes
 * provided in h3c.err / h3s.err.
 */
static ssize_t h3_trailers_to_htx(struct qcs *qcs, const struct buffer *buf,
                                  uint64_t len, char fin)
{
	struct h3s *h3s = qcs->ctx;
	struct h3c *h3c = h3s->h3c;
	struct buffer *tmp = get_trash_chunk();
	struct buffer *appbuf = NULL;
	struct htx *htx = NULL;
	struct htx_sl *sl;
	uint32_t data_ofs = 0; /* used to rollback on error */
	struct http_hdr list[global.tune.max_http_hdr * 2];
	enum http_parser_status prs_status;
	int qpack_err;
	int ret;

	TRACE_ENTER(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);

	if (!len && !fin) {
		/* Ignore empty frame to prevent unnecessary appbuf alloc. Not
		 * performed though if FIN is set as HTX EOM must be reported.
		 */
		TRACE_STATE("skip parsing of empty HEADERS frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
		goto out;
	}

	if (len) {
		ret = qpack_decode_fs((const unsigned char *)b_head(buf), len,
		                      tmp, list, sizeof(list) / sizeof(list[0]));
		if (ret < 0) {
			TRACE_ERROR("QPACK decoding error", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
			if ((qpack_err = qpack_err_decode(ret)) >= 0)
				h3c->err = qpack_err;
			len = -1;
			goto out;
		}
	}

	if (!(appbuf = qcc_get_stream_rxbuf(qcs))) {
		TRACE_ERROR("HTX buffer alloc failure", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		len = -1;
		goto out;
	}
	BUG_ON(!b_size(appbuf)); /* TODO */
	htx = htx_from_buf(appbuf);
	data_ofs = htx->data;
	/* Do not decode trailers if there is remaining data left, for similar
	 * reasons as h3_resp_headers_to_htx(), unless trailer frame is empty.
	 */
	if (len && !htx_is_empty(htx)) {
		qcs->flags |= QC_SF_DEM_FULL;
		len = 0;
		goto out;
	}

	if (!h3s->data_len) {
		/* Notify that no body is present. This can only happens if
		 * there is H3 HEADERS as trailers without or empty H3 DATA
		 * frame. So this is probably not realistice ?
		 *
		 * TODO if sl is NULL because already consumed there is no way
		 * to notify about missing body.
		 */
		sl = http_get_stline(htx);
		if (sl)
			sl->flags |= HTX_SL_F_BODYLESS;
		else
			TRACE_ERROR("cannot notify missing body after trailers", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
	}

	if (!len) {
		/* Ensure EOM is reported when an empty frame is handled. */
		if (!htx_set_eom(htx)) {
			TRACE_ERROR("cannot set EOM", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			len = -1;
			goto out;
		}

		TRACE_STATE("EOM reported after empty frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
		goto out;
	}

	prs_status = http_trailers_to_htx(list, htx, (qcs->qcc->flags & QC_CF_IS_BACK) ? HTTP_PF_DIR_RES : 0);
	switch (prs_status) {
	case HTTP_PRS_SUCCESS:
		break;

	case HTTP_PRS_PHDR_TRL:
		/* RFC 9114 4.3. HTTP Control Data
		 *
		 * Pseudo-header fields MUST NOT appear in trailer sections.
		 */
		TRACE_ERROR("pseudo-header field in trailers", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;

	case HTTP_PRS_INV_HNAME:
		TRACE_ERROR("invalid characters in field name", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;

	case HTTP_PRS_FORB_TRL:
		TRACE_ERROR("forbidden HTTP/3 headers", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;

	case HTTP_PRS_INV_HVAL:
		/* RFC 9114 10.3 Intermediary-Encapsulation Attacks
		 *
		 * While most values that can be encoded will not alter field
		 * parsing, carriage return (ASCII 0x0d), line feed (ASCII 0x0a),
		 * and the null character (ASCII 0x00) might be exploited by an
		 * attacker if they are translated verbatim. Any request or
		 * response that contains a character not permitted in a field
		 * value MUST be treated as malformed
		 */
		TRACE_ERROR("control character present in trailer value", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		h3s->err = H3_ERR_MESSAGE_ERROR;
		qcc_report_glitch(h3c->qcc, 1);
		len = -1;
		goto out;

	default:
		/* Not a protocol error, only the trailers block could not
		 * be emitted, so do not count a glitch (note: this might be
		 * caused by too large trailers).
		 */
		TRACE_ERROR("cannot add trailer", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
		len = -1;
		goto out;
	}

	if (fin)
		htx_set_eom(htx);

 out:
	/* HTX may be non NULL if error before previous htx_to_buf(). */
	if (appbuf) {
		if ((ssize_t)len < 0) {
			/* Rollback the partial conversion. Note that a pointer on
			 * the tail block cannot be used for this because it encodes
			 * a block position and adding blocks may compact the block
			 * table, so rely on the amount of data that was present
			 * before the conversion instead.
			 */
			htx_truncate(htx, data_ofs);
		}
		htx_to_buf(htx, appbuf);
	}

	TRACE_LEAVE(H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
	return len;
}

/* Copy from buffer <buf> a H3 DATA frame of length <len> in QUIC stream <qcs>
 * HTX buffer. <fin> must be set if this is the last data to transfer from this
 * stream.
 *
 * Returns the number of consumed bytes or a negative error code.
 */
static ssize_t h3_data_to_htx(struct qcs *qcs, const struct buffer *buf,
                              uint64_t len, char fin)
{
	struct buffer *appbuf = NULL;
	struct htx *htx = NULL;
	size_t htx_sent = 0, ret;
	int htx_space;
	char *head;

	TRACE_ENTER(H3_EV_RX_FRAME|H3_EV_RX_DATA, qcs->qcc->conn, qcs);

	if (len > b_data(buf)) {
		/* Either a truncated frame was received or content is split
		 * across multiple buffers. Only handle the available content.
		 * <len> may be set to zero if only the frame header is there.
		 */
		len = b_data(buf);
		fin = 0;
	}

	if (!len && !fin) {
		/* No content to handle, nothing to consume. */
		TRACE_STATE("no DATA content to consume", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
		goto out;
	}

	/* Allocation is necessary even if <len> is 0 as FIN must be set in HTX output. */
	if (!(appbuf = qcc_get_stream_rxbuf(qcs))) {
		TRACE_ERROR("data buffer alloc failure", H3_EV_RX_FRAME|H3_EV_RX_DATA, qcs->qcc->conn, qcs);
		goto err;
	}

	htx = htx_from_buf(appbuf);

	if (!len) {
		/* Ensure EOM is reported when an empty frame is handled. */
		if (!htx_set_eom(htx)) {
			TRACE_ERROR("cannot set EOM", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			goto err;
		}

		TRACE_STATE("EOM reported after empty frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
		goto out;
	}

	head = b_head(buf);
 retry:
	htx_space = htx_free_data_space(htx);
	if (!htx_space) {
		qcs->flags |= QC_SF_DEM_FULL;
		goto out;
	}

	if (len > htx_space) {
		/* Reduce content if not enough space in output buffer. */
		len = htx_space;
		fin = 0;
	}

	if (head + len > b_wrap(buf)) {
		size_t contig = b_wrap(buf) - head;
		htx_sent = htx_add_data(htx, ist2(b_head(buf), contig));
		if (htx_sent < contig) {
			qcs->flags |= QC_SF_DEM_FULL;
			goto out;
		}

		len -= contig;
		head = b_orig(buf);
		goto retry;
	}

	htx_sent += ret = htx_add_data(htx, ist2(head, len));
	if (ret < len) {
		qcs->flags |= QC_SF_DEM_FULL;
		goto out;
	}

	if (fin && len == ret)
		htx_set_eom(htx);

 out:
	if (appbuf)
		htx_to_buf(htx, appbuf);

	TRACE_LEAVE(H3_EV_RX_FRAME|H3_EV_RX_DATA, qcs->qcc->conn, qcs);
	return htx_sent;

 err:
	TRACE_DEVEL("leaving on error", H3_EV_RX_FRAME|H3_EV_RX_DATA, qcs->qcc->conn, qcs);
	return -1;
}

/* Parse a SETTINGS frame of length <len> and of payload <buf>. An empty frame
 * is supported : this will leave the parameters to their default value.
 *
 * Returns the number of consumed bytes or a negative error code.
 */
static ssize_t h3_parse_settings_frm(struct h3c *h3c, const struct buffer *buf,
                                     size_t len)
{
	struct buffer b;
	uint64_t id, value;
	size_t ret = 0;
	long mask = 0;   /* used to detect duplicated settings identifier */

	TRACE_ENTER(H3_EV_RX_FRAME|H3_EV_RX_SETTINGS, h3c->qcc->conn);

	/* Work on a copy of <buf>. */
	b = b_make(b_orig(buf), b_size(buf), b_head_ofs(buf), len);

	while (b_data(&b)) {
		if (!b_quic_dec_int(&id, &b, &ret) || !b_quic_dec_int(&value, &b, &ret)) {
			h3c->err = H3_ERR_FRAME_ERROR;
			return -1;
		}

		h3_debug_printf(stderr, "%s id: %llu value: %llu\n",
		                __func__, (unsigned long long)id, (unsigned long long)value);

		/* RFC 9114 Section 7.2.4. SETTINGS
		 *
		 * The same setting identifier MUST NOT occur more than once in the
		 * SETTINGS frame.  A receiver MAY treat the presence of duplicate
		 * setting identifiers as a connection error of type H3_SETTINGS_ERROR.
		 */

		/* Ignore duplicate check for ID too big used for GREASE. */
		if (id < (8 * sizeof(mask))) {
			if (ha_bit_test(id, &mask)) {
				h3c->err = H3_ERR_SETTINGS_ERROR;
				return -1;
			}
			ha_bit_set(id, &mask);
		}

		switch (id) {
		case H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY:
			h3c->qpack_max_table_capacity = value;
			break;
		case H3_SETTINGS_MAX_FIELD_SECTION_SIZE:
			h3c->max_field_section_size = value;
			break;
		case H3_SETTINGS_QPACK_BLOCKED_STREAMS:
			h3c->qpack_blocked_streams = value;
			break;

		case H3_SETTINGS_RESERVED_0:
		case H3_SETTINGS_RESERVED_2:
		case H3_SETTINGS_RESERVED_3:
		case H3_SETTINGS_RESERVED_4:
		case H3_SETTINGS_RESERVED_5:
			/* RFC 9114 Section 7.2.4.1. Defined SETTINGS Parameters
			 *
			 * Setting identifiers which were defined in [HTTP/2] where there is no
			 * corresponding HTTP/3 setting have also been reserved
			 * (Section 11.2.2).  These reserved settings MUST NOT be sent, and
			 * their receipt MUST be treated as a connection error of type
			 * H3_SETTINGS_ERROR.
			 */
			h3c->err = H3_ERR_SETTINGS_ERROR;
			return -1;
		default:
			/* MUST be ignored */
			break;
		}
	}

	TRACE_LEAVE(H3_EV_RX_FRAME|H3_EV_RX_SETTINGS, h3c->qcc->conn);
	return ret;
}

static ssize_t h3_parse_goaway_frm(struct h3c *h3c, const struct buffer *buf,
                                   size_t len)
{
	struct buffer b;
	uint64_t id;
	size_t ret = 0;

	TRACE_ENTER(H3_EV_RX_FRAME, h3c->qcc->conn);

	b = b_make(b_orig(buf), b_size(buf), b_head_ofs(buf), len);
	if (!b_quic_dec_int(&id, &b, &ret)) {
		/* RFC 9114 7.1. Frame Layout
		 *
		 * Each frame's payload MUST contain exactly the fields identified in
		 * its description. A frame payload that contains additional bytes after
		 * the identified fields or a frame payload that terminates before the
		 * end of the identified fields MUST be treated as a connection error of
		 * type H3_FRAME_ERROR.
		 */
		TRACE_ERROR("truncated GOAWAY frame", H3_EV_RX_FRAME, h3c->qcc->conn);
		h3c->err = H3_ERR_FRAME_ERROR;
		return -1;
	}

	if (ret != len) {
		TRACE_ERROR("mismatch on GOAWAY frame length", H3_EV_RX_FRAME, h3c->qcc->conn);
		h3c->err = H3_ERR_FRAME_ERROR;
		return -1;
	}

	if ((h3c->flags & H3_CF_GOAWAY_RECV) && id > h3c->id_shut_r) {
		h3c->err = H3_ERR_ID_ERROR;
		return -1;
	}

	h3c->flags |= H3_CF_GOAWAY_RECV;
	h3c->id_shut_r = id;

	/* RFC 9114 5.2. Connection Shutdown
	 *
	 * Endpoints MUST NOT initiate new requests or promise new pushes on the
	 * connection after receipt of a GOAWAY frame from the peer. Clients MAY
	 * establish a new connection to send additional requests.
	 */
	h3c->qcc->flags |= QC_CF_CONN_SHUT;
	qcc_report_term_evt(h3c->qcc, muxc_tevt_type_goaway_rcvd);

	TRACE_LEAVE(H3_EV_RX_FRAME, h3c->qcc->conn);
	return ret;
}

/* Parses a CANCEL_PUSH or MAX_PUSH_ID frame on <buf> buffer of <len> length.
 * Returns 0 on success or a negative value on parsing error.
 */
static int h3_parse_push_frm(struct h3c *h3c, const struct buffer *buf, size_t len)
{
	struct buffer b;
	uint64_t push_id;
	size_t vlen = 0;
	int ret = 0;

	TRACE_ENTER(H3_EV_RX_FRAME, h3c->qcc->conn);

	b = b_make(b_orig(buf), b_size(buf), b_head_ofs(buf), len);
	if (!b_quic_dec_int(&push_id, &b, &vlen)) {
		TRACE_ERROR("truncated push frame", H3_EV_RX_FRAME, h3c->qcc->conn);
		h3c->err = H3_ERR_FRAME_ERROR;
		ret = -1;
		goto end;
	}

	if (vlen != len) {
		TRACE_ERROR("mismatch on push frame length", H3_EV_RX_FRAME, h3c->qcc->conn);
		h3c->err = H3_ERR_FRAME_ERROR;
		ret = -1;
		goto end;
	}

 end:
	TRACE_LEAVE(H3_EV_RX_FRAME, h3c->qcc->conn);
	return ret;
}

/* Transcode HTTP/3 payload received in buffer <b> to HTX data for stream
 * <qcs>. If <fin> is set, it indicates that no more data will arrive after.
 *
 * It may be necessary to call this function with an empty input buffer to
 * signal a standalone FIN.
 *
 * Returns the amount of decoded bytes from <b> or a negative error code. A
 * null value can be returned even if input buffer is not empty, meaning that
 * transcoding cannot be performed due to partial HTTP/3 content. Receive
 * operation may be called later with newer data available.
 */
static ssize_t h3_rcv_buf(struct qcs *qcs, struct buffer *b, int fin)
{
	struct h3s *h3s = qcs->ctx;
	struct h3c *h3c = h3s->h3c;
	ssize_t total = 0, ret = 0;
	struct buffer aligned = BUF_NULL;

	TRACE_ENTER(H3_EV_RX_FRAME, qcs->qcc->conn, qcs);

	if (quic_stream_is_uni(qcs->id) && !(h3s->flags & H3_SF_UNI_INIT)) {
		ret = h3_init_uni_stream(h3c, qcs, b);
		if (ret < 0) {
			TRACE_ERROR("cannot initialize uni stream", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			goto err;
		}
		else if (!ret) {
			/* not enough data to initialize uni stream, retry later */
			goto done;
		}

		total += ret;
	}

	if (quic_stream_is_uni(qcs->id) && (h3s->flags & H3_SF_UNI_NO_H3)) {
		/* For non-h3 STREAM, parse it and return immediately. */
		if ((ret = h3_parse_uni_stream_no_h3(qcs, b, fin)) < 0) {
			TRACE_ERROR("error when parsing non-HTTP3 uni stream", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			goto err;
		}

		total += ret;
		goto done;
	}

	/* RFC 9114 6.2.1. Control Streams
	 *
	 * The sender MUST NOT close the control stream, and the receiver MUST NOT
	 * request that the sender close the control stream.  If either control
	 * stream is closed at any point, this MUST be treated as a connection
	 * error of type H3_CLOSED_CRITICAL_STREAM.
	 */
	if (h3s->type == H3S_T_CTRL && fin) {
		TRACE_ERROR("control stream closed by remote peer", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
		qcc_set_error(qcs->qcc, H3_ERR_CLOSED_CRITICAL_STREAM, 1,
		              muxc_tevt_type_proto_err);
		qcc_report_glitch(qcs->qcc, 1);
		goto err;
	}

	if (!b_data(b) && fin) {
		TRACE_PROTO("received FIN without data", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);

		/* RFC 9114 7.1. Frame Layout
		 *
		 * When a stream terminates cleanly, if the last frame on the stream was
		 * truncated, this MUST be treated as a connection error of type
		 * H3_FRAME_ERROR.
		 */
		if (h3s->demux_frame_len) {
			TRACE_ERROR("truncated frame on FIN", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_FRAME_ERROR, 1, muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}

		/* FIN received, ensure body length is conform to any content-length header. */
		if ((h3s->flags & H3_SF_HAVE_CLEN) && h3_check_body_size(qcs, 1)) {
			qcc_abort_stream_read(qcs, h3s->err);
			qcc_reset_stream(qcs, h3s->err, se_tevt_type_proto_err);
			goto done;
		}

		if (quic_stream_is_bidi(qcs->id)) {
			/* No header seen, HTTP message is malformed. */
			if (h3s->st_req == H3S_ST_REQ_BEFORE) {
				const int code = !conn_is_back(qcs->qcc->conn) ? H3_ERR_REQUEST_INCOMPLETE : H3_ERR_MESSAGE_ERROR;
				TRACE_ERROR("incomplete request/response closed with standalone FIN", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_abort_stream_read(qcs, code);
				qcc_reset_stream(qcs, code, se_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto done;
			}

			if (qcs_http_handle_standalone_fin(qcs)) {
				TRACE_ERROR("cannot set EOM", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, H3_ERR_INTERNAL_ERROR, 1,
				              muxc_tevt_type_internal_err);
				goto err;
			}
		}

		goto done;
	}

	while (b_data(b) && !(qcs->flags & QC_SF_DEM_FULL) && ret >= 0) {
		uint64_t ftype, flen;
		char last_stream_frame = 0;

		if (!h3s->demux_frame_len) {
			/* Switch to a new frame. */
			size_t hlen = h3_decode_frm_header(&ftype, &flen, b);
			if (!hlen) {
				if (fin) {
					TRACE_ERROR("truncated H3 frame header", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
					qcc_set_error(qcs->qcc, H3_ERR_FRAME_ERROR, 1, muxc_tevt_type_proto_err);
					qcc_report_glitch(qcs->qcc, 1);
					goto err;
				}

				TRACE_PROTO("pause parsing on incomplete frame header", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				break;
			}

			h3s->demux_frame_type = ftype;
			h3s->demux_frame_len = flen;
			total += hlen;
			TRACE_PROTO("parsing a new frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			h3_inc_frame_type_cnt(h3c->prx_counters, ftype);

			if ((ret = h3_check_frame_valid(h3c, qcs, ftype))) {
				TRACE_ERROR("received an invalid frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, ret, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			if (h3s->type == H3S_T_REQ && ftype == H3_FT_DATA) {
				h3s->data_len += flen;

				if (h3s->flags & H3_SF_HAVE_CLEN) {
					/* Check that content-length is not exceeded by a new DATA frame.
					 * Error immediately set by the following function if necessary.
					 */
					if (h3_check_body_size(qcs, (fin && flen == b_data(b))))
						break;
				}
				else if (qcs->sd) {
					/* content-length not present, update estimated payload length. */
					qcs->sd->kip += flen;
				}
			}
		}

		/* RFC 9114 7.1. Frame Layout
		 *
		 * When a stream terminates cleanly, if the last frame on the stream was
		 * truncated, this MUST be treated as a connection error of type
		 * H3_FRAME_ERROR.
		 */
		if (fin && h3s->demux_frame_len > b_data(b)) {
			TRACE_ERROR("truncated frame on FIN", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_FRAME_ERROR, 1, muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		}

		flen = h3s->demux_frame_len;
		ftype = h3s->demux_frame_type;

		/* Most HTTP/3 registered frames can only be parsed once fully
		 * received. Only DATA and extension frames can be parsed in a
		 * streaming manner.
		 */
		if (ftype != H3_FT_DATA && h3_frame_is_known(ftype)) {
			/* Reject frames bigger than bufsize.
			 *
			 * TODO HEADERS should in complement be limited with H3
			 * SETTINGS_MAX_FIELD_SECTION_SIZE parameter to prevent
			 * excessive decompressed size.
			 */
			if (flen > qcm_stream_rx_bufsz()) {
				TRACE_ERROR("received a too big frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, H3_ERR_EXCESSIVE_LOAD, 1,
				              muxc_tevt_type_other_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			/* Only parse full HTTP/3 frames. */
			if (flen > b_data(b)) {
				TRACE_PROTO("pause parsing on incomplete payload", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				break;
			}

			/* HEADERS frame must be aligned before parsing. This
			 * is a requirement for qpack_decode_fs().
			 *
			 * TODO implement wrapping content decoding in
			 * qpack_decode_fs() to remove alignment requirement
			 */
			if (ftype == H3_FT_HEADERS && b_head(b) + flen > b_wrap(b)) {
				const size_t contig = b_wrap(b) - b_head(b);

				/* Cannot realign on the original area as this
				 * would mangle the base ncbuf MUX storage.
				 * Switch to a temporary area for the remainder
				 * of this parsing iteration.
				 */

				/* TODO use a thread-local static storage buf,
				 * safe as not kept beyond current call.
				 * Do not rely on trash as already used by H3/QPACK parsers.
				 */
				if (!b_alloc(&aligned, DB_MUX_RX)) {
					TRACE_ERROR("Rx aligned buffer alloc failure", H3_EV_RX_FRAME|H3_EV_RX_HDR, qcs->qcc->conn, qcs);
					qcc_set_error(qcs->qcc, H3_ERR_INTERNAL_ERROR, 1, muxc_tevt_type_internal_err);
					goto err;
				}

				TRACE_PROTO("realign frame content", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				memmove(aligned.area, b_head(b), contig);
				memmove(aligned.area + contig, b_orig(b), b_data(b) - contig);
				b->area = aligned.area;
				b->head = 0;
			}
		}

		last_stream_frame = (fin && flen == b_data(b));

		/* Check content-length equality with DATA frames length on the last frame. */
		if (last_stream_frame && h3s->flags & H3_SF_HAVE_CLEN && h3_check_body_size(qcs, last_stream_frame))
			break;

		switch (ftype) {
		case H3_FT_DATA:
			ret = h3_data_to_htx(qcs, b, flen, last_stream_frame);
			h3s->st_req = H3S_ST_REQ_DATA;
			break;
		case H3_FT_HEADERS:
			if (h3s->st_req == H3S_ST_REQ_BEFORE) {
				if (!conn_is_back(qcs->qcc->conn)) {
					/* set the global hardening context to our current one */
					http_hdng_chk = h3s->hdng_chk;
					ret = h3_req_headers_to_htx(qcs, b, flen, last_stream_frame);
					/* and collect what was found */
					h3s->hdng_chk = http_hdng_chk;
					http_reset_hardening_check(&http_hdng_chk);

					h3s->st_req = H3S_ST_REQ_HEADERS;
				}
				else {
					/* set the global hardening context to our current one */
					http_hdng_chk = h3s->hdng_chk;
					ret = h3_resp_headers_to_htx(qcs, b, flen, last_stream_frame);
					/* and collect what was found */
					h3s->hdng_chk = http_hdng_chk;
					http_reset_hardening_check(&http_hdng_chk);

					/* Check if an interim or final response was parsed. */
					if (h3s->flags & H3_SF_RECV_INTERIM) {
						/* Interim resp: do not advance <st_req>. */
						qcs->flags |= QC_SF_EOI_SUSPENDED;
					}
					else {
						/* Final resp: mark <st_req> as headers received. */
						h3s->st_req = H3S_ST_REQ_HEADERS;
						qcs->flags &= ~QC_SF_EOI_SUSPENDED;
					}
				}

				/* Update estimated payload with content-length value if present.
				 * On FE side, <sd> may be NULL on h3_req_headers_to_htx()
				 * error or if stream is already closed.
				 */
				if (qcs->sd && h3s->flags & H3_SF_HAVE_CLEN)
					qcs->sd->kip = h3s->body_len;
			}
			else {
				/* set the global hardening context to our current one */
				http_hdng_chk = h3s->hdng_chk;
				ret = h3_trailers_to_htx(qcs, b, flen, last_stream_frame);
				/* and collect what was found */
				h3s->hdng_chk = http_hdng_chk;
				http_reset_hardening_check(&http_hdng_chk);
				h3s->st_req = H3S_ST_REQ_TRAILERS;
			}

			if (h3c->err) {
				qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			break;
		case H3_FT_CANCEL_PUSH:
			if (h3_parse_push_frm(h3c, b, flen)) {
				qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			/* RFC 9114 7.2.3. CANCEL_PUSH
			 *
			 * If a CANCEL_PUSH frame is received that
			 * references a push ID greater than currently allowed on the
			 * connection, this MUST be treated as a connection error of type
			 * H3_ID_ERROR.
			 *
			 * If a server receives a CANCEL_PUSH frame for a push ID
			 * that has not yet been mentioned by a PUSH_PROMISE frame, this MUST be
			 * treated as a connection error of type H3_ID_ERROR.
			 */
			TRACE_ERROR("reject CANCEL_PUSH from peer", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_ID_ERROR, 1, muxc_tevt_type_proto_err);
			qcc_report_glitch(qcs->qcc, 1);
			goto err;
		case H3_FT_GOAWAY:
			ret = h3_parse_goaway_frm(qcs->qcc->ctx, b, flen);
			if (ret < 0) {
				TRACE_ERROR("error on GOAWAY parsing", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(h3c->qcc, 1);
				goto err;
			}
			break;
		case H3_FT_SETTINGS:
			ret = h3_parse_settings_frm(qcs->qcc->ctx, b, flen);
			if (ret < 0) {
				TRACE_ERROR("error on SETTINGS parsing", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}
			h3c->flags |= H3_CF_SETTINGS_RECV;
			break;
		case H3_FT_PUSH_PROMISE:
			/* h3_check_frame_valid() must reject on server side. */
			BUG_ON(!conn_is_back(qcs->qcc->conn));

			if (unlikely(!flen)) {
				/* RFC 9114 7.1. Frame Layout
				 *
				 * Each frame's payload MUST contain exactly the fields identified in
				 * its description. A frame payload that contains additional bytes after
				 * the identified fields or a frame payload that terminates before the
				 * end of the identified fields MUST be treated as a connection error of
				 * type H3_FRAME_ERROR.
				 */
				TRACE_ERROR("truncated PUSH_PROMISE frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
				qcc_set_error(qcs->qcc, H3_ERR_FRAME_ERROR, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			/* RFC 9114 7.2.5. PUSH_PROMISE
			 *
			 * A client MUST treat
			 * receipt of a PUSH_PROMISE frame that contains a larger push ID than
			 * the client has advertised as a connection error of H3_ID_ERROR.
			 */
			TRACE_ERROR("Received unexpected PUSH_PROMISE frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
			qcc_set_error(qcs->qcc, H3_ERR_ID_ERROR, 1, muxc_tevt_type_proto_err);
			goto err;
		case H3_FT_MAX_PUSH_ID:
			/* h3_check_frame_valid() must reject on client side. */
			BUG_ON(conn_is_back(qcs->qcc->conn));

			if (h3_parse_push_frm(h3c, b, flen)) {
				qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
				qcc_report_glitch(qcs->qcc, 1);
				goto err;
			}

			/* silently consume the frame content as haproxy never opens push streams */
			ret = flen;
			break;
		default:
			if (quic_stream_is_bidi(qcs->id) && last_stream_frame) {
				/* No header seen, HTTP message is malformed. */
				if (h3s->st_req == H3S_ST_REQ_BEFORE) {
					TRACE_ERROR("incomplete request/response closed by unknown frame", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
					h3s->err = !conn_is_back(qcs->qcc->conn) ? H3_ERR_REQUEST_INCOMPLETE : H3_ERR_MESSAGE_ERROR;
					qcc_report_glitch(qcs->qcc, 1);
					ret = -1;
					break;
				}

				/* Reuse wrapper function to easily set EOM on HTX message. */
				if (qcs_http_handle_standalone_fin(qcs)) {
					TRACE_ERROR("cannot set EOM", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
					qcc_set_error(qcs->qcc, H3_ERR_INTERNAL_ERROR, 1,
					              muxc_tevt_type_internal_err);
					goto err;
				}
			}

			ret = MIN(flen, b_data(b));
			break;
		}

		if (ret > 0) {
			BUG_ON(h3s->demux_frame_len < ret);
			h3s->demux_frame_len -= ret;
			b_del(b, ret);
			total += ret;
		}
	}

	if (unlikely(h3c->err)) {
		/* Should be dead code : err conn must be handled directly after frame parsing and redirected to err label. */
		WARN_ON(1, "h3c error not correctly handled");
		if (!(qcs->qcc->flags & (QC_CF_ERR_CONN|QC_CF_ERRL)))
			qcc_set_error(qcs->qcc, h3c->err, 1, muxc_tevt_type_proto_err);
		goto err;
	}

	/* Reset demux frame type for traces. */
	if (!h3s->demux_frame_len)
		h3s->demux_frame_type = H3_FT_UNINIT;

	/* Interrupt decoding on stream/connection error detected. */
	if (h3s->err) {
		/* TODO Only unimplemented CONNECT reports H3_ERR_REQUEST_REJECTED here. */
		const int tevt =
		  (h3s->err == H3_ERR_REQUEST_REJECTED) ? 0 : se_tevt_type_proto_err;
		qcc_abort_stream_read(qcs, h3s->err);
		qcc_reset_stream(qcs, h3s->err, tevt);
		total += b_data(b);
		goto done;
	}
	else if (unlikely(ret < 0)) {
		qcc_set_error(qcs->qcc, H3_ERR_INTERNAL_ERROR, 1, muxc_tevt_type_internal_err);
		goto err;
	}

	/* TODO may be useful to wakeup the MUX if blocked due to full buffer.
	 * However, currently, io-cb of MUX does not handle Rx.
	 */

 done:
	b_free(&aligned);
	TRACE_LEAVE(H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
	return total;

 err:
	b_free(&aligned);
	TRACE_DEVEL("leaving on error", H3_EV_RX_FRAME, qcs->qcc->conn, qcs);
	return -1;
}

/* Emit SETTINGS frame on <qcs> control uni-stream.
 *
 * On success return the number of sent bytes. A negative code is used on
 * error.
 */
static int h3_control_send(struct qcs *qcs, void *ctx)
{
	int err;
	int ret;
	struct h3c *h3c = ctx;
	unsigned char data[(2 + 3) * 2 * QUIC_VARINT_MAX_SIZE]; /* enough for 3 settings */
	struct buffer pos, *res;
	size_t frm_len;

	TRACE_ENTER(H3_EV_TX_FRAME|H3_EV_TX_SETTINGS, qcs->qcc->conn, qcs);

	BUG_ON_HOT(h3c->flags & H3_CF_SETTINGS_SENT);

	ret = 0;
	pos = b_make((char *)data, sizeof(data), 0, 0);

	frm_len = quic_int_getsize(H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY) +
		quic_int_getsize(h3_settings_qpack_max_table_capacity) +
		quic_int_getsize(H3_SETTINGS_QPACK_BLOCKED_STREAMS) +
		quic_int_getsize(h3_settings_qpack_blocked_streams);
	if (h3_settings_max_field_section_size) {
		frm_len += quic_int_getsize(H3_SETTINGS_MAX_FIELD_SECTION_SIZE) +
		quic_int_getsize(h3_settings_max_field_section_size);
	}

	b_quic_enc_int(&pos, H3_UNI_S_T_CTRL, 0);
	/* Build a SETTINGS frame */
	b_quic_enc_int(&pos, H3_FT_SETTINGS, 0);
	b_quic_enc_int(&pos, frm_len, 0);
	b_quic_enc_int(&pos, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0);
	b_quic_enc_int(&pos, h3_settings_qpack_max_table_capacity, 0);
	b_quic_enc_int(&pos, H3_SETTINGS_QPACK_BLOCKED_STREAMS, 0);
	b_quic_enc_int(&pos, h3_settings_qpack_blocked_streams, 0);
	if (h3_settings_max_field_section_size) {
		b_quic_enc_int(&pos, H3_SETTINGS_MAX_FIELD_SECTION_SIZE, 0);
		b_quic_enc_int(&pos, h3_settings_max_field_section_size, 0);
	}

	if (!(res = qcc_get_stream_txbuf(qcs, &err, 0))) {
		/* Only memory failure can cause buf alloc error for control stream due to qcs_send_metadata() usage. */
		TRACE_ERROR("cannot allocate Tx buffer", H3_EV_TX_FRAME|H3_EV_TX_SETTINGS, qcs->qcc->conn, qcs);
		goto err;
	}

	if (b_room(res) < b_data(&pos)) {
		// TODO the mux should be put in blocked state, with
		// the stream in state waiting for settings to be sent
		ABORT_NOW();
	}

	ret = b_force_xfer(res, &pos, b_data(&pos));
	if (ret > 0) {
		/* Register qcs for sending before other streams. */
		qcc_send_stream(qcs, 1, ret);
		h3c->flags |= H3_CF_SETTINGS_SENT;
	}

	TRACE_LEAVE(H3_EV_TX_FRAME|H3_EV_TX_SETTINGS, qcs->qcc->conn, qcs);
	return ret;

 err:
	TRACE_DEVEL("leaving on error", H3_EV_TX_FRAME|H3_EV_TX_SETTINGS, qcs->qcc->conn, qcs);
	return -1;
}

/* Encode header field name <n> value <v> into <buf> buffer using QPACK. Strip
 * any leading/trailing WS in value prior to encoding.
 *
 * Returns 0 on success else non zero.
 */
static int h3_encode_header(struct buffer *buf,
                            const struct ist n, const struct ist v)
{
	struct ist v_strip;
	char *ptr;

	/* trim leading/trailing LWS */
	for (v_strip = v; istlen(v_strip); --v_strip.len) {
		ptr = istptr(v_strip);
		if (unlikely(HTTP_IS_LWS(*ptr)))
			++v_strip.ptr;
		else if (!unlikely(HTTP_IS_LWS(ptr[istlen(v_strip) - 1])))
			break;
	}

	return qpack_encode_header(buf, n, v_strip);
}

/* Convert a HTX start-line and associated headers stored in <htx> into a
 * HTTP/3 HEADERS request frame. HTX blocks are removed up to end-of-trailer
 * included.
 *
 * Returns the amount of consumed bytes from <htx> buffer or a negative error
 * code.
 */
static int h3_req_headers_send(struct qcs *qcs, struct htx *htx, char *fin)
{
	struct h3s *h3s = qcs->ctx;
	int err;
	struct http_hdr list[global.tune.max_http_hdr * 2];
	struct buffer headers_buf = BUF_NULL;
	struct buffer *res;
	enum htx_blk_type type;
	struct htx_blk *blk;
	struct htx_sl *sl;
	struct ist meth, uri, scheme = IST_NULL, auth = IST_NULL, at;
	int frame_length_size;  /* size in bytes of frame length varint field */
	int smallbuf = 1;
	int ret = 0;
	int hdr;

	TRACE_ENTER(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);

	hdr = 0;
	sl = NULL;
	for (blk = htx_get_head_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		type = htx_get_blk_type(blk);

		switch (type) {
		case HTX_BLK_EOH:
			goto end_loop;

		case HTX_BLK_REQ_SL:
			BUG_ON(sl); /* Only one start-line expected */
			sl = htx_get_blk_ptr(htx, blk);
			meth = htx_sl_req_meth(sl);
			uri = htx_sl_req_uri(sl);
			break;

		case HTX_BLK_HDR:
			if (unlikely(hdr >= sizeof(list) / sizeof(list[0]) - 1)) {
				TRACE_ERROR("too many headers", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
				goto err;
			}

			list[hdr].n = htx_get_blk_name(htx, blk);
			list[hdr].v = htx_get_blk_value(htx, blk);

			++hdr;
			break;

		default:
			break;
		}
	}

 end_loop:
	BUG_ON(!sl); /* start-line must be present. */
	/* marker for end of headers */
	list[hdr].n = ist("");

 retry:
	res = smallbuf ? qcc_get_stream_txbuf(qcs, &err, 1) :
	                 qcc_realloc_stream_txbuf(qcs);
	if (!res) {
		/* detect alloc failure for qcc_get_stream_txbuf() / qcc_realloc_stream_txbuf() */
		if (!smallbuf || err) {
			TRACE_ERROR("cannot allocate Tx buffer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}

		TRACE_STATE("buf window full", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto end;
	}

	if (unlikely(b_contig_space(res) < 5))
		goto err_full;

	/* Start the headers after frame type + length */
	headers_buf = b_make(b_tail(res) + 5, b_contig_space(res) - 5, 0, 0);

	TRACE_DATA("encoding HEADERS frame", H3_EV_TX_FRAME|H3_EV_TX_HDR,
	           qcs->qcc->conn, qcs);
	if (qpack_encode_field_section_line(&headers_buf))
		goto err_full;

	if (qpack_encode_method(&headers_buf, sl->info.req.meth, meth))
		goto err_full;
	if (sl->info.req.meth == HTTP_METH_HEAD)
		h3s->flags |= H3_SF_BODYLESS_RSP;
	h3_trace_header(ist(":method"), meth, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);

	if (uri.ptr[0] != '/' && uri.ptr[0] != '*') {
		int len = 1;

		/* the URI seems to start with a scheme */
		while (len < uri.len && uri.ptr[len] != ':')
			len++;

		if (len + 2 < uri.len && uri.ptr[len + 1] == '/' && uri.ptr[len + 2] == '/') {
			/* make the uri start at the authority now */
			scheme = ist2(uri.ptr, len);
			uri = istadv(uri, len + 3);

			/* find the auth part of the URI. As per RFC3986#3.2,
			 * it ends at the first '/', '?' or '#'.
			 */
			auth = ist2(uri.ptr, 0);
			while (auth.len < uri.len && auth.ptr[auth.len] != '/' &&
			       auth.ptr[auth.len] != '?' && auth.ptr[auth.len] != '#')
				auth.len++;

			uri = istadv(uri, auth.len);

			for (at = ist2(istend(auth), 0); at.ptr > auth.ptr; at.ptr--) {
				if (at.ptr[-1] == '@') {
					auth = ist2(at.ptr, istend(auth) - at.ptr);
					break;
				}
			}
		}
	}

	if (!uri.len)
		uri = ((sl->info.req.meth == HTTP_METH_OPTIONS) ? ist("*") : ist("/"));
	else if (*uri.ptr != '/' && *uri.ptr != '*') {
		struct buffer *path = get_trash_chunk();

		if (!chunk_memcat(path, "/", 1) || !chunk_memcat(path, uri.ptr, uri.len))
			goto err;
		uri = ist2(b_orig(path), b_data(path));
	}

	if (!istlen(scheme)) {
		if ((sl->flags & (HTX_SL_F_HAS_SCHM|HTX_SL_F_SCHM_HTTP)) == (HTX_SL_F_HAS_SCHM|HTX_SL_F_SCHM_HTTP))
			scheme = ist("http");
		else
			scheme = ist("https");
	}

	if (qpack_encode_scheme(&headers_buf, scheme))
		goto err_full;
	h3_trace_header(ist(":scheme"), scheme, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);

	if (qpack_encode_path(&headers_buf, uri))
		goto err_full;
	h3_trace_header(ist(":path"), uri, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);

	if (istlen(auth)) {
		if (qpack_encode_auth(&headers_buf, auth))
			goto err_full;
		h3_trace_header(ist(":authority"), auth, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);
	}

#if defined(USE_TRACE)
	if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED &&
	    TRACE_ENABLED(TRACE_LEVEL_USER, H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, 0, 0, 0)) {
		int i;
		for (i = 0; list[i].n.len; ++i)
			h3_trace_header(list[i].n, list[i].v, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);
	}
#endif

	if (!(sl->flags & HTX_SL_F_XFER_LEN)) {
		/* Extra care required for HTTP/1 responses without Content-Length nor
		 * chunked encoding. In this case, shutw callback will be use to signal
		 * the end of the message. QC_SF_UNKNOWN_PL_LENGTH is set to prevent a
		 * RESET_STREAM emission in this case.
		 */
		qcs->flags |= QC_SF_UNKNOWN_PL_LENGTH;
	}

	/* Encode every parsed headers, stop at empty one. */
	for (hdr = 0; hdr < sizeof(list) / sizeof(list[0]); ++hdr) {
		if (isteq(list[hdr].n, ist("")))
			break;

		/* RFC 9114 4.2. HTTP Fields
		 *
		 * An intermediary transforming an HTTP/1.x message to HTTP/3
		 * MUST remove connection-specific header fields as discussed in
		 * Section 7.6.1 of [HTTP], or their messages will be treated by
		 * other HTTP/3 endpoints as malformed.
		 */
		if (isteq(list[hdr].n, ist("connection")) ||
		    isteq(list[hdr].n, ist("proxy-connection")) ||
		    isteq(list[hdr].n, ist("keep-alive")) ||
		    isteq(list[hdr].n, ist("upgrade")) ||
		    isteq(list[hdr].n, ist("transfer-encoding"))) {
			continue;
		}
		else if (isteq(list[hdr].n, ist("te"))) {
			/* "te" may only be sent with "trailers" if this value
			 * is present, otherwise it must be deleted.
			 */
			const struct ist v = istist(list[hdr].v, ist("trailers"));
			if (!isttest(v) || (v.len > 8 && v.ptr[8] != ','))
				continue;
			list[hdr].v = ist("trailers");
		}

		/* host only encoded if authority is not set */
		if (istlen(auth) && isteq(list[hdr].n, ist("host")))
			continue;

		if (h3_encode_header(&headers_buf, list[hdr].n, list[hdr].v))
			goto err_full;
	}

	/* Now that all headers are encoded, we are certain that res buffer is
	 * big enough
	 */
	frame_length_size = quic_int_getsize(b_data(&headers_buf));
	res->head += 4 - frame_length_size;
	b_putchr(res, 0x01); /* h3 HEADERS frame type */
	b_quic_enc_int(res, b_data(&headers_buf), 0);
	b_add(res, b_data(&headers_buf));

	ret = 0;
	blk = htx_get_head_blk(htx);
	while (blk) {
		type = htx_get_blk_type(blk);
		ret += htx_get_blksz(blk);
		if (blk->flags & HTX_BLK_FL_EOM) {
			TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
			*fin = 1;
		}
		blk = htx_remove_blk(htx, blk);
		if (type == HTX_BLK_EOH)
			break;
	}

 end:
	TRACE_LEAVE(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return ret;

 err_full:
	if (smallbuf) {
		TRACE_DEVEL("retry with a full buffer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		smallbuf = 0;
		goto retry;
	}
 err:
	TRACE_DEVEL("leaving on error", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return -1;
}

/* Convert a HTX status-line and associated headers stored into <htx> into a
 * HTTP/3 HEADERS response frame. HTX blocks are removed up to end-of-trailer
 * included.
 *
 * Returns the amount of consumed bytes from <htx> buffer or a negative error
 * code.
 */
static int h3_resp_headers_send(struct qcs *qcs, struct htx *htx, char *fin)
{
	struct h3s *h3s = qcs->ctx;
	int err;
	struct buffer headers_buf = BUF_NULL;
	struct buffer *res;
	struct http_hdr list[global.tune.max_http_hdr * 2];
	struct htx_sl *sl;
	struct htx_blk *blk;
	enum htx_blk_type type;
	int frame_length_size;  /* size in bytes of frame length varint field */
	int smallbuf = 1;
	int ret = 0;
	int hdr;
	int status = 0;

	TRACE_ENTER(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);

	sl = NULL;
	hdr = 0;
	for (blk = htx_get_head_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		type = htx_get_blk_type(blk);

		if (type == HTX_BLK_EOH)
			break;

		if (type == HTX_BLK_RES_SL) {
			/* start-line -> HEADERS h3 frame */
			BUG_ON(sl);
			sl = htx_get_blk_ptr(htx, blk);
			status = sl->info.res.status;
			if (status < 100 || status > 999) {
				TRACE_ERROR("invalid response status code", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
				goto err;
			}
			else if (status >= 100 && status < 200) {
				TRACE_USER("handling interim HTX response", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
				BUG_ON(conn_is_back(qcs->qcc->conn)); /* H3_SF_SENT_INTERIM is FE side only. */
				h3s->flags |= H3_SF_SENT_INTERIM;
			}
			else {
				TRACE_USER("handling final HTX response", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
				h3s->flags &= ~H3_SF_SENT_INTERIM;
			}

#if defined(USE_TRACE)
			if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED) {
				char sts[4];
				h3_trace_header(ist(":status"), ist(ultoa_r(status, sts, sizeof(sts))),
				                H3_EV_TX_FRAME|H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__,
				                qcs->qcc, qcs);
			}
#endif
		}
		else if (type == HTX_BLK_HDR) {
			if (unlikely(hdr >= sizeof(list) / sizeof(list[0]) - 1)) {
				TRACE_ERROR("too many headers", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
				goto err;
			}
			list[hdr].n = htx_get_blk_name(htx, blk);
			list[hdr].v = htx_get_blk_value(htx, blk);
			hdr++;
		}
		else {
			/* Unhandled HTX block type. */
			ABORT_NOW();
			goto err;
		}
	}

	/* Current function expects HTX start-line to be present. This also
	 * ensures <status> conformance has been checked prior to encoding it.
	 */
	BUG_ON(!sl);

	list[hdr].n = ist("");

#if defined(USE_TRACE)
	if ((TRACE_SOURCE)->verbosity >= H3_VERB_ADVANCED &&
	    TRACE_ENABLED(TRACE_LEVEL_USER, H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, 0, 0, 0)) {
		int i;
		for (i = 0; list[i].n.len; ++i)
			h3_trace_header(list[i].n, list[i].v, H3_EV_TX_HDR, ist(TRC_LOC), __FUNCTION__, qcs->qcc, qcs);
	}
#endif

 retry:
	res = smallbuf ? qcc_get_stream_txbuf(qcs, &err, 1) :
	                 qcc_realloc_stream_txbuf(qcs);
	if (!res) {
		/* detect alloc failure for qcc_get_stream_txbuf() / qcc_realloc_stream_txbuf() */
		if (!smallbuf || err) {
			TRACE_ERROR("cannot allocate Tx buffer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}

		TRACE_STATE("buf window full", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto end;
	}

	/* Reserve space for frame type + length as a max varint size. */
	if (unlikely(b_contig_space(res) < 5)) {
		/* Most of the times, h3_resp_headers_send() is only called one
		 * time per stream, so buffer will be empty. However, this
		 * assumption is invalid when handling interim responses, so
		 * it's important to check out buffer remaining space.
		 */
		goto err_full;
	}

	/* Start the headers after frame type + length */
	headers_buf = b_make(b_tail(res) + 5, b_contig_space(res) - 5, 0, 0);

	TRACE_DATA("encoding HEADERS frame", H3_EV_TX_FRAME|H3_EV_TX_HDR,
	           qcs->qcc->conn, qcs);
	if (qpack_encode_field_section_line(&headers_buf))
		goto err_full;
	if (qpack_encode_int_status(&headers_buf, status)) {
		TRACE_ERROR("error during status code encoding", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto err_full;
	}

	if (!(sl->flags & HTX_SL_F_XFER_LEN)) {
		/* Extra care required for HTTP/1 responses without Content-Length nor
		 * chunked encoding. In this case, shutw callback will be use to signal
		 * the end of the message. QC_SF_UNKNOWN_PL_LENGTH is set to prevent a
		 * RESET_STREAM emission in this case.
		 */
		qcs->flags |= QC_SF_UNKNOWN_PL_LENGTH;
	}

	for (hdr = 0; hdr < sizeof(list) / sizeof(list[0]); ++hdr) {
		if (isteq(list[hdr].n, ist("")))
			break;

		/* RFC 9114 4.2. HTTP Fields
		 *
		 * An intermediary transforming an HTTP/1.x message to HTTP/3
		 * MUST remove connection-specific header fields as discussed in
		 * Section 7.6.1 of [HTTP], or their messages will be treated by
		 * other HTTP/3 endpoints as malformed.
		 */
		if (isteq(list[hdr].n, ist("connection")) ||
		    isteq(list[hdr].n, ist("proxy-connection")) ||
		    isteq(list[hdr].n, ist("keep-alive")) ||
		    isteq(list[hdr].n, ist("upgrade")) ||
		    isteq(list[hdr].n, ist("transfer-encoding"))) {
			continue;
		}
		else if (isteq(list[hdr].n, ist("te"))) {
			/* "te" may only be sent with "trailers" if this value
			 * is present, otherwise it must be deleted.
			 */
			const struct ist v = istist(list[hdr].v, ist("trailers"));
			if (!isttest(v) || (v.len > 8 && v.ptr[8] != ','))
				continue;
			list[hdr].v = ist("trailers");
		}

		if (h3_encode_header(&headers_buf, list[hdr].n, list[hdr].v))
			goto err_full;
	}

	/* Now that all headers are encoded, we are certain that res buffer is
	 * big enough
	 */

	/* Encode H3 HEADERS frame type + frame length. If buffer is empty,
	 * length is encoded on min varint size and buf head is realigned.
	 * However, if it still contains a previously encoded interim response
	 * not yet emitted, buf head must not be adjusted and frame length is
	 * encoded as a 4-bytes varint so that responses are contiguous.
	 */
	if (!b_data(res)) {
		frame_length_size = quic_int_getsize(b_data(&headers_buf));
		res->head += 4 - frame_length_size;
		b_putchr(res, 0x01); /* h3 HEADERS frame type */
		b_quic_enc_int(res, b_data(&headers_buf), 0);
	}
	else {
		b_putchr(res, 0x01); /* h3 HEADERS frame type */
		b_quic_enc_int(res, b_data(&headers_buf), 4);
	}
	b_add(res, b_data(&headers_buf));

	ret = 0;
	blk = htx_get_head_blk(htx);
	while (blk) {
		type = htx_get_blk_type(blk);
		ret += htx_get_blksz(blk);
		if (blk->flags & HTX_BLK_FL_EOM) {
			TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
			*fin = 1;
		}
		blk = htx_remove_blk(htx, blk);
		if (type == HTX_BLK_EOH)
			break;
	}

 end:
	TRACE_LEAVE(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return ret;

 err_full:
	if (b_data(res)) {
		/* Output buffer already contains data : this may happens after
		 * HTTP interim response encoding. Try to release buffer to be
		 * able to encode newer interim or final response.
		 */
		if (qcc_release_stream_txbuf(qcs)) {
			TRACE_DEVEL("cannot release buf", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			return 0;
		}

		TRACE_DEVEL("retry after buf release", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto retry;
	}

	if (smallbuf) {
		TRACE_DEVEL("retry with a full buffer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		smallbuf = 0;
		goto retry;
	}
 err:
	TRACE_DEVEL("leaving on error", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return -1;
}

/* Convert a series of HTX trailer blocks from <htx> buffer into <qcs> buffer
 * as a HTTP/3 HEADERS frame. Forbidden trailers are skipped. HTX trailer
 * blocks are removed from <htx> up to end-of-trailer included.
 *
 * If only a EOT HTX block is present without trailer, no H3 frame is produced.
 * Caller is responsible to emit an empty QUIC STREAM frame to signal the end
 * of the stream.
 *
 * Returns the amount of consumed bytes from <htx> buffer or a negative error
 * code.
 */
static int h3_resp_trailers_send(struct qcs *qcs, struct htx *htx, char *fin)
{
	int err;
	struct buffer headers_buf;
	struct buffer *res;
	struct http_hdr list[global.tune.max_http_hdr];
	struct htx_blk *blk;
	enum htx_blk_type type;
	char *tail;
	int ret = 0;
	int hdr;

	TRACE_ENTER(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);

	hdr = 0;

	/* Skip the trailers because the corresponding conf option was set. On
	 * the frontend side, these are response trailers. On the backend side,
	 * these are request trailers.
	 */
	if ((!(qcs->qcc->flags & QC_CF_IS_BACK) && (qcs->qcc->proxy->options & PR_O_HTTP_DROP_RES_TRLS)) ||
	    ((qcs->qcc->flags & QC_CF_IS_BACK) && (qcs->qcc->proxy->options & PR_O_HTTP_DROP_REQ_TRLS)))
		goto skip_trailers;

	for (blk = htx_get_head_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		type = htx_get_blk_type(blk);

		if (type == HTX_BLK_EOT)
			break;

		if (type == HTX_BLK_TLR) {
			if (unlikely(hdr >= sizeof(list) / sizeof(list[0]) - 1)) {
				TRACE_ERROR("too many headers", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
				goto err;
			}
			list[hdr].n = htx_get_blk_name(htx, blk);
			list[hdr].v = htx_get_blk_value(htx, blk);
			hdr++;
		}
		else if (type != HTX_BLK_NOOP) {
			TRACE_ERROR("unexpected HTX block", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}
	}

 skip_trailers:
	if (!hdr) {
		/* No headers encoded here so no need to generate a H3 HEADERS
		 * frame. Mux will send an empty QUIC STREAM frame with FIN.
		 */
		TRACE_DATA("skipping trailer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto truncate_htx;
	}

	list[hdr].n = ist("");

 retry:
	if (!(res = qcc_get_stream_txbuf(qcs, &err, 0))) {
		if (err) {
			TRACE_ERROR("cannot allocate Tx buffer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			goto err;
		}

		TRACE_STATE("buf window full", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto end;
	}

	while (1) {
		b_reset(&headers_buf);
		headers_buf = b_make(b_tail(res), b_contig_space(res), 0, 0);
		/* At least 9 bytes to store frame type + length as a varint max size */
		if (b_size(&headers_buf) > 9 || !b_space_wraps(res))
			break;
		if (qcc_realign_stream_txbuf(qcs, res))
			break;
	}

	/* Not enough room for headers and at least one trailers byte, try to
	 * release the current buffer and allocate a new one. If not possible,
	 * stconn layer will subscribe on SEND.
	 */
	if (b_size(&headers_buf) <= 9) {
		TRACE_STATE("not enough room for trailers frame", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto err_full;
	}

	/* Start the headers after frame type + length */
	headers_buf = b_make(b_peek(res, b_data(res) + 9), b_contig_space(res) - 9, 0, 0);

	if (qpack_encode_field_section_line(&headers_buf)) {
		TRACE_STATE("not enough room for trailers section line", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto err_full;
	}

	tail = b_tail(&headers_buf);
	for (hdr = 0; hdr < sizeof(list) / sizeof(list[0]); ++hdr) {
		if (isteq(list[hdr].n, ist("")))
			break;

		/* forbidden HTTP/3 headers, cf h3_resp_headers_send() */
		if (isteq(list[hdr].n, ist("host")) ||
		    isteq(list[hdr].n, ist("content-length")) ||
		    isteq(list[hdr].n, ist("connection")) ||
		    isteq(list[hdr].n, ist("proxy-connection")) ||
		    isteq(list[hdr].n, ist("keep-alive")) ||
		    isteq(list[hdr].n, ist("upgrade")) ||
		    isteq(list[hdr].n, ist("te")) ||
		    isteq(list[hdr].n, ist("transfer-encoding"))) {
			continue;
		}

		if (h3_encode_header(&headers_buf, list[hdr].n, list[hdr].v)) {
			TRACE_STATE("not enough room for all trailers", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			goto err_full;
		}
	}

	/* Check that at least one header was encoded in buffer. */
	if (b_tail(&headers_buf) == tail) {
		/* No headers encoded here so no need to generate a H3 HEADERS
		 * frame. Mux will send an empty QUIC STREAM frame with FIN.
		 */
		TRACE_DATA("skipping trailer", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	}
	else {
		/* Now that all headers are encoded, we are certain that res
		 * buffer is big enough.
		 */
		TRACE_DATA("encoding TRAILERS frame", H3_EV_TX_FRAME|H3_EV_TX_HDR,
			   qcs->qcc->conn, qcs);
		b_putchr(res, 0x01); /* h3 HEADERS frame type */
		b_quic_enc_int(res, b_data(&headers_buf), 8);
		b_add(res, b_data(&headers_buf));
	}

 truncate_htx:
	/* Encoding success, truncate HTX blocks until EOT. */
	blk = htx_get_head_blk(htx);
	while (blk) {
		type = htx_get_blk_type(blk);
		ret += htx_get_blksz(blk);
		if (blk->flags & HTX_BLK_FL_EOM) {
			TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
			*fin = 1;
		}
		blk = htx_remove_blk(htx, blk);
		if (type == HTX_BLK_EOT)
			break;
	}

 end:
	TRACE_LEAVE(H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return ret;

 err_full:
	/* Try to release buffer if not empty. */
	if (b_data(res)) {
		if (qcc_release_stream_txbuf(qcs)) {
			TRACE_DEVEL("cannot release buf", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
			return 0;
		}

		TRACE_DEVEL("retry after buf release", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto retry;
	}

	TRACE_ERROR("trailers too large for encoding", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);

 err:
	TRACE_DEVEL("leaving on error", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
	return -1;
}

/* Convert a series of HTX data blocks from <htx> buffer of size <count> into
 * HTTP/3 frames encoded into <qcs> Tx buffer. The caller must also specify the
 * underlying HTX area via <buf> as this will be used if zero-copy can be
 * performed.
 *
 * Returns the amount of consumed bytes from <htx> buffer, which corresponds to
 * the length sum of encoded frames payload. A negative error code is returned
 * in case of a fatal error which should caused a connection closure.
 */
static int h3_resp_data_send(struct qcs *qcs, struct htx *htx,
                             struct buffer *buf, size_t count, char *fin)
{
	int err;
	struct buffer outbuf;
	struct buffer *res;
	size_t total = 0;
	int bsize, fsize, hsize;
	struct htx_blk *blk;
	enum htx_blk_type type;

	TRACE_ENTER(H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);

 new_frame:
	if (!count || htx_is_empty(htx))
		goto end;

	blk = htx_get_head_blk(htx);
	type = htx_get_blk_type(blk);
	fsize = bsize = htx_get_blksz(blk);

	/* h3 DATA headers : 1-byte frame type + varint frame length */
	hsize = 1 + QUIC_VARINT_MAX_SIZE;

	if (type != HTX_BLK_DATA)
		goto end;

	if (!(res = qcc_get_stream_txbuf(qcs, &err, 0))) {
		if (err) {
			TRACE_ERROR("cannot allocate Tx buffer", H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);
			goto err;
		}

		TRACE_STATE("buf window full", H3_EV_TX_FRAME|H3_EV_TX_HDR, qcs->qcc->conn, qcs);
		goto end;
	}

	/* If HTX contains only one DATA block, try to exchange it with MUX
	 * buffer to perform zero-copy. This is only achievable if MUX buffer
	 * is currently empty.
	 */
	if (unlikely(fsize == count && b_size(res) == b_size(buf) &&
	             !b_data(res) &&
	             htx_nbblks(htx) == 1 && type == HTX_BLK_DATA)) {
		void *old_area = res->area;
		const int eom = blk->flags & HTX_BLK_FL_EOM;

		TRACE_DATA("perform zero-copy DATA transfer",
		           H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);

		/* remap MUX buffer to HTX area, keep an offset for H3 header. */
		*res = b_make(buf->area, buf->size,
		              sizeof(struct htx) + blk->addr - hsize, 0);

		/* write H3 header frame before old HTX block. */
		b_putchr(res, 0x00); /* h3 frame type = DATA */
		b_quic_enc_int(res, fsize, QUIC_VARINT_MAX_SIZE); /* h3 frame length */
		b_add(res, fsize);

		/* assign old MUX area to HTX buffer. */
		buf->area = old_area;
		buf->data = buf->head = 0;
		total += fsize;

		if (eom) {
			TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
			*fin = 1;
		}

		goto end;
	}

	if (fsize > count)
		fsize = count;

	while (1) {
		b_reset(&outbuf);
		outbuf = b_make(b_tail(res), b_contig_space(res), 0, 0);
		if (b_size(&outbuf) > hsize || !b_space_wraps(res))
			break;
		if (qcc_realign_stream_txbuf(qcs, res))
			break;
	}

	/* Not enough room for headers and at least one data byte, try to
	 * release the current buffer and allocate a new one. If not possible,
	 * stconn layer will subscribe on SEND.
	 */
	if (b_size(&outbuf) <= hsize) {
		TRACE_STATE("not enough room for data frame", H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);
		if (qcc_release_stream_txbuf(qcs))
			goto end;

		/* Buffer released, restart processing. */
		goto new_frame;
	}

	if (b_size(&outbuf) < hsize + fsize)
		fsize = b_size(&outbuf) - hsize;
	BUG_ON(fsize <= 0);

	TRACE_DATA("encoding DATA frame", H3_EV_TX_FRAME|H3_EV_TX_DATA,
	           qcs->qcc->conn, qcs);
	b_putchr(&outbuf, 0x00);        /* h3 frame type = DATA */
	b_quic_enc_int(&outbuf, fsize, 0); /* h3 frame length */

	b_putblk(&outbuf, htx_get_blk_ptr(htx, blk), fsize);
	total += fsize;
	count -= fsize;

	if (fsize == bsize) {
		if (blk->flags & HTX_BLK_FL_EOM) {
			TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
			*fin = 1;
		}
		htx_remove_blk(htx, blk);
	}
	else
		htx_cut_data_blk(htx, blk, fsize);

	/* commit the buffer */
	b_add(res, b_data(&outbuf));
	goto new_frame;

 end:
	TRACE_LEAVE(H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);
	return total;

 err:
	BUG_ON(total); /* Must return HTX removed size if at least on frame encoded. */
	TRACE_DEVEL("leaving on error", H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);
	return -1;
}

/* Transcode HTX data from <buf> of length <count> into HTTP/3 frame for <qcs>
 * stream instance. Successfully transcoded HTX blocks are removed from input
 * buffer.
 *
 * <fin> is used as an output boolean. It will be set if the last blocks of the
 * HTX message were encoded, which should trigger a FIN STREAM emission.
 *
 * Returns the amount of consumed bytes from <buf>. In case of error,
 * connection is flagged and transcoding is interrupted. The returned value is
 * unchanged though.
 */
static size_t h3_snd_buf(struct qcs *qcs, struct buffer *buf, size_t count, char *fin)
{
	size_t total = 0;
	enum htx_blk_type btype;
	struct htx *htx;
	struct htx_blk *blk;
	uint32_t bsize;
	int32_t idx;
	int ret = 0;

	TRACE_ENTER(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);

	*fin = 0;
	htx = htx_from_buf(buf);

	while (count && !htx_is_empty(htx) && qcc_stream_can_send(qcs) && ret >= 0) {
		idx = htx_get_head(htx);
		blk = htx_get_blk(htx, idx);
		btype = htx_get_blk_type(blk);
		bsize = htx_get_blksz(blk);

		switch (btype) {
		case HTX_BLK_REQ_SL:
			ret = h3_req_headers_send(qcs, htx, fin);
			if (ret > 0) {
				total += ret;
				count -= ret;
				if (ret < bsize)
					goto out;
			}
			break;

		case HTX_BLK_RES_SL:
			/* start-line -> HEADERS h3 frame (FE side) */
			ret = h3_resp_headers_send(qcs, htx, fin);
			if (ret > 0) {
				total += ret;
				count -= ret;
				if (ret < bsize)
					goto out;
			}
			break;

		case HTX_BLK_DATA:
			ret = h3_resp_data_send(qcs, htx, buf, count, fin);
			if (ret > 0) {
				/* Reload HTX. This is necessary if 0-copy was performed. */
				htx = htx_from_buf(buf);

				total += ret;
				count -= ret;
				if (ret < bsize)
					goto out;
			}
			break;

		case HTX_BLK_TLR:
		case HTX_BLK_EOT:
			ret = h3_resp_trailers_send(qcs, htx, fin);
			if (ret > 0) {
				total += ret;
				count -= ret;
				if (ret < bsize)
					goto out;
			}
			break;

		case HTX_BLK_NOOP:
			/* Nothing is emitted for a NOOP block. But if it
			 * carries the EOM flag, the end of the message is
			 * reported.
			 */
			if (blk->flags & HTX_BLK_FL_EOM) {
				TRACE_USER("transcoding last HTX message", H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
				*fin = 1;
			}
			htx_remove_blk(htx, blk);
			total += bsize;
			count -= bsize;
			break;

		default:
			htx_remove_blk(htx, blk);
			total += bsize;
			count -= bsize;
			break;
		}
	}

	/* Interrupt sending on fatal error. */
	if (unlikely(ret < 0)) {
		qcc_set_error(qcs->qcc, H3_ERR_INTERNAL_ERROR, 1, muxc_tevt_type_internal_err);
		goto out;
	}

	/* RFC 9114 4.1. HTTP Message Framing
	 *
	 * A server can send a complete response prior to the client sending an
	 * entire request if the response does not depend on any portion of the
	 * request that has not been sent and received. When the server does not
	 * need to receive the remainder of the request, it MAY abort reading
	 * the request stream, send a complete response, and cleanly close the
	 * sending part of the stream. The error code H3_NO_ERROR SHOULD be used
	 * when requesting that the client stop sending on the request stream.
	 * Clients MUST NOT discard complete responses as a result of having
	 * their request terminated abruptly, though clients can always discard
	 * responses at their discretion for other reasons. If the server sends
	 * a partial or complete response but does not abort reading the
	 * request, clients SHOULD continue sending the content of the request
	 * and close the stream normally.
	 */

	/* TODO deactivate for now STOP_SENDING emission on complete response.
	 * In particular, this may prevent FIN transmission to stream layer
	 * which results in transfers reported as prematurely aborted (cL--).
	 */
#if 0
	if (unlikely(*fin && !qcs_is_close_remote(qcs))) {
	        /* Generate a STOP_SENDING if full response transferred before
	         * receiving the full request.
	         */
	        qcc_abort_stream_read(qcs, H3_ERR_NO_ERROR);
	}
#endif

 out:
	htx_to_buf(htx, buf);
	TRACE_LEAVE(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
	return total;
}

static size_t h3_nego_ff(struct qcs *qcs, size_t count)
{
	int err;
	struct buffer *res;
	int hsize;
	size_t sz, ret = 0;

	TRACE_ENTER(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);

 start:
	if (!(res = qcc_get_stream_txbuf(qcs, &err, 0))) {
		if (err) {
			qcs->sd->iobuf.flags |= IOBUF_FL_NO_FF;
			goto end;
		}

		qcs->sd->iobuf.flags |= IOBUF_FL_FF_BLOCKED;
		goto end;
	}

	/* h3 DATA headers : 1-byte frame type + varint frame length */
	hsize = 1 + QUIC_VARINT_MAX_SIZE;
	while (1) {
		if (b_contig_space(res) >= hsize || !b_space_wraps(res))
			break;
		if (qcc_realign_stream_txbuf(qcs, res))
			break;
	}

	/* Not enough room for headers and at least one data byte, block the
	 * stream. It is expected that the stream connector layer will subscribe
	 * on SEND.
	 */
	if (b_contig_space(res) <= hsize) {
		if (qcc_release_stream_txbuf(qcs)) {
			qcs->sd->iobuf.flags |= IOBUF_FL_FF_BLOCKED;
			goto end;
		}

		/* Buffer released, restart processing. */
		goto start;
	}

	/* Cannot forward more than available room in output buffer */
	sz = b_contig_space(res) - hsize;
	if (count > sz)
		count = sz;

	qcs->sd->iobuf.buf = res;
	qcs->sd->iobuf.offset = hsize;
	qcs->sd->iobuf.data = 0;

	ret = count;
  end:
	TRACE_LEAVE(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
	return ret;
}

/* Finalize encoding of a HTTP/3 data frame after zero-copy for <qcs> stream.
 * No frame is encoded if <qcs> iobuf indicates that no data were transferred.
 *
 * Return the payload size of the H3 data frame or 0 if no frame encoded.
 */
static size_t h3_done_ff(struct qcs *qcs)
{
	size_t total = 0;
	TRACE_ENTER(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);

	h3_debug_printf(stderr, "%s\n", __func__);

	b_check(qcs->sd->iobuf.buf);

	if (qcs->sd->iobuf.data) {
		TRACE_DATA("encoding DATA frame (fast forward)",
		           H3_EV_TX_FRAME|H3_EV_TX_DATA, qcs->qcc->conn, qcs);

		b_sub(qcs->sd->iobuf.buf, qcs->sd->iobuf.data);
		b_putchr(qcs->sd->iobuf.buf, 0x00); /* h3 frame type = DATA */
		b_quic_enc_int(qcs->sd->iobuf.buf, qcs->sd->iobuf.data, QUIC_VARINT_MAX_SIZE); /* h3 frame length */
		b_add(qcs->sd->iobuf.buf, qcs->sd->iobuf.data);

		total = qcs->sd->iobuf.offset + qcs->sd->iobuf.data;
	}

	TRACE_LEAVE(H3_EV_STRM_SEND, qcs->qcc->conn, qcs);
	return total;
}

/* Notify about a closure on <qcs> stream requested by the remote peer.
 *
 * Stream channel <side> is explained relative to our endpoint : WR for
 * STOP_SENDING or RD for RESET_STREAM reception. Callback decode_qcs() is used
 * instead for closure performed using a STREAM frame with FIN bit.
 *
 * The main objective of this function is to check if closure is valid
 * according to HTTP/3 specification.
 *
 * Returns 0 on success else non-zero. A CONNECTION_CLOSE is generated on
 * error.
 */
static int h3_close(struct qcs *qcs, enum qcc_app_ops_close_side side)
{
	struct h3s *h3s = qcs->ctx;
	struct h3c *h3c = h3s->h3c;;

	/* RFC 9114 6.2.1. Control Streams
	 *
	 * The sender
	 * MUST NOT close the control stream, and the receiver MUST NOT
	 * request that the sender close the control stream.  If either
	 * control stream is closed at any point, this MUST be treated
	 * as a connection error of type H3_CLOSED_CRITICAL_STREAM.
	 */
	if (qcs == h3c->ctrl_strm || h3s->type == H3S_T_CTRL) {
		TRACE_ERROR("closure detected on control stream", H3_EV_H3S_END, qcs->qcc->conn, qcs);
		qcc_set_error(qcs->qcc, H3_ERR_CLOSED_CRITICAL_STREAM, 1,
		              muxc_tevt_type_proto_err);
		qcc_report_glitch(qcs->qcc, 1);
		return 1;
	}
	else if (h3s->type == H3S_T_QPACK_DEC || h3s->type == H3S_T_QPACK_ENC) {
		TRACE_ERROR("closure detected on QPACK stream", H3_EV_H3S_END, qcs->qcc->conn, qcs);
		qcc_set_error(qcs->qcc, H3_ERR_CLOSED_CRITICAL_STREAM, 1,
		              muxc_tevt_type_proto_err);
		qcc_report_glitch(qcs->qcc, 1);
		return 1;
	}

	return 0;
}

static void h3_lclose(struct qcs *qcs, enum qcc_app_ops_lclose_mode mode)
{
	TRACE_ENTER(H3_EV_H3S_END, qcs->qcc->conn, qcs);

	/* RFC 9114 4.1.1. Request Cancellation and Rejection
	 *
	 * Servers MUST NOT use the H3_REQUEST_REJECTED error code for requests
	 * that were partially or fully processed. When a server abandons a
	 * response after partial processing, it SHOULD abort its response
	 * stream with the error code H3_REQUEST_CANCELLED.
	 * Client SHOULD use the error code H3_REQUEST_CANCELLED to cancel requests.
	 */

	/* Following the above recommendations, H3_REQUEST_REJECTED is never
	 * used in practice in haproxy as a server on shut as upper stream
	 * layer is instantiated immediately with HEADERS content attached. The
	 * only exception is for stream closure after GOAWAY emission.
	 */

	switch (mode) {
	case QCC_APP_OPS_LCLO_MODE_NORMAL:
		/* Close stream with FIN. This can only be performed if at
		 * least HEADERS frame was emitted, or else some clients close
		 * the connection with H3_FRAME_UNEXPECTED.
		 */
		if (qcs->tx.fc.off_soft) {
			TRACE_STATE("close stream with empty fin", H3_EV_H3S_END, qcs->qcc->conn, qcs);
			qcs->flags |= QC_SF_FIN_STREAM;
			qcc_send_stream(qcs, 0, 0);
		}
		else {
			TRACE_STATE("reset stream as no content emitted yet", H3_EV_H3S_END, qcs->qcc->conn, qcs);
			qcc_reset_stream(qcs, H3_ERR_REQUEST_CANCELLED, se_tevt_type_shutw);
		}
		break;

	case QCC_APP_OPS_LCLO_MODE_ABORT:
		TRACE_STATE("cancel stream", H3_EV_H3S_END, qcs->qcc->conn, qcs);
		qcc_reset_stream(qcs, H3_ERR_REQUEST_CANCELLED, se_tevt_type_cancelled);
		break;

	case QCC_APP_OPS_LCLO_MODE_KILL_CONN:
		TRACE_STATE("kill stream", H3_EV_H3S_END, qcs->qcc->conn, qcs);
		qcc_reset_stream(qcs, H3_ERR_EXCESSIVE_LOAD, se_tevt_type_cancelled);
		if (!(qcs->qcc->flags & (QC_CF_ERR_CONN|QC_CF_ERRL))) {
			qcc_set_error(qcs->qcc, H3_ERR_EXCESSIVE_LOAD, 1,
			              muxc_tevt_type_graceful_shut);
		}
		break;

	case QCC_APP_OPS_LCLO_MODE_READ:
		TRACE_STATE("request stream read channel closure", H3_EV_H3S_END, qcs->qcc->conn, qcs);
		qcc_abort_stream_read(qcs, H3_ERR_REQUEST_CANCELLED);
		break;
	}

	TRACE_LEAVE(H3_EV_H3S_END, qcs->qcc->conn, qcs);
}

/* Allocates HTTP/3 stream context relative to <qcs>. If the operation cannot
 * be performed, an error is returned and <qcs> context is unchanged.
 *
 * Returns 0 on success else non-zero.
 */
static int h3_attach(struct qcs *qcs, void *conn_ctx)
{
	struct h3c *h3c = conn_ctx;
	struct h3s *h3s = NULL;

	TRACE_ENTER(H3_EV_H3S_NEW, qcs->qcc->conn, qcs);

	h3s = pool_alloc(pool_head_h3s);
	if (!h3s) {
		TRACE_ERROR("h3s allocation failure", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
		goto err;
	}

	qcs->ctx = h3s;
	h3s->h3c = conn_ctx;

	h3s->demux_frame_len = 0;
	h3s->demux_frame_type = H3_FT_UNINIT;
	h3s->body_len = 0;
	h3s->data_len = 0;
	h3s->flags = 0;
	h3s->err = 0;
	http_reset_hardening_check(&h3s->hdng_chk);

	if (quic_stream_is_bidi(qcs->id)) {
		h3s->hdng_chk.rules = h3c->hdng_prf->mask;
		h3s->type = H3S_T_REQ;
		h3s->st_req = H3S_ST_REQ_BEFORE;
		qcs_wait_http_req(qcs);
	}
	else {
		/* stream type must be decoded for unidirectional streams */
		h3s->type = H3S_T_UNKNOWN;
	}

	/* RFC 9114 5.2. Connection Shutdown
	 *
	 * Upon sending
	 * a GOAWAY frame, the endpoint SHOULD explicitly cancel (see
	 * Sections 4.1.1 and 7.2.3) any requests or pushes that have
	 * identifiers greater than or equal to the one indicated, in
	 * order to clean up transport state for the affected streams.
	 * The endpoint SHOULD continue to do so as more requests or
	 * pushes arrive.
	 */
	if (h3c->flags & H3_CF_GOAWAY_SENT && qcs->id >= h3c->id_shut_l &&
	    quic_stream_is_bidi(qcs->id)) {
		/* Local stack should not attach stream to a closed connection. */
		BUG_ON(quic_stream_is_local(qcs->qcc, qcs->id));

		TRACE_STATE("close stream outside of GOAWAY range", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
		qcc_abort_stream_read(qcs, H3_ERR_REQUEST_REJECTED);
		qcc_reset_stream(qcs, H3_ERR_REQUEST_REJECTED, 0);
	}

	/* TODO support push uni-stream rejection. */

	TRACE_LEAVE(H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
	return 0;

 err:
	TRACE_DEVEL("leaving in error", H3_EV_H3S_NEW, qcs->qcc->conn, qcs);
	return 1;
}

static void h3_detach(struct qcs *qcs)
{
	struct h3s *h3s = qcs->ctx;

	TRACE_ENTER(H3_EV_H3S_END, qcs->qcc->conn, qcs);

	pool_free(pool_head_h3s, h3s);
	qcs->ctx = NULL;

	TRACE_LEAVE(H3_EV_H3S_END, qcs->qcc->conn, qcs);
}

/* Generate a GOAWAY frame for <h3c> connection on the control stream.
 *
 * Returns 0 on success else non-zero.
 */
static int h3_send_goaway(struct h3c *h3c)
{
	int err;
	struct qcs *qcs = h3c->ctrl_strm;
	struct buffer pos, *res;
	unsigned char data[3 * QUIC_VARINT_MAX_SIZE];
	uint64_t id_goaway;
	size_t frm_len;
	size_t xfer;

	TRACE_ENTER(H3_EV_H3C_END, h3c->qcc->conn);

	/* RFC 9114 5.2. Connection Shutdown
	 *
	 * The GOAWAY frame contains an identifier that
	 * indicates to the receiver the range of requests or pushes that were
	 * or might be processed in this connection. The server sends a client-
	 * initiated bidirectional stream ID; the client sends a push ID.
	 */
	id_goaway = !conn_is_back(h3c->qcc->conn) ?
	  h3c->qcc->largest_bidi_r : 0;

	if (!qcs) {
		TRACE_ERROR("control stream not initialized", H3_EV_H3C_END, h3c->qcc->conn);
		goto err;
	}

	pos = b_make((char *)data, sizeof(data), 0, 0);

	frm_len = quic_int_getsize(id_goaway);
	b_quic_enc_int(&pos, H3_FT_GOAWAY, 0);
	b_quic_enc_int(&pos, frm_len, 0);
	b_quic_enc_int(&pos, id_goaway, 0);

	res = qcc_get_stream_txbuf(qcs, &err, 0);
	if (!res || b_room(res) < b_data(&pos) ||
	    qfctl_sblocked(&qcs->tx.fc) || qfctl_sblocked(&h3c->qcc->tx.fc)) {
		/* Do not try forcefully to emit GOAWAY if no buffer available or not enough space left. */
		TRACE_ERROR("cannot send GOAWAY", H3_EV_H3C_END, h3c->qcc->conn, qcs);
		goto err;
	}

	xfer = b_force_xfer(res, &pos, b_data(&pos));
	qcc_send_stream(qcs, 1, xfer);

	h3c->id_shut_l = id_goaway;
	h3c->flags |= H3_CF_GOAWAY_SENT;
	TRACE_LEAVE(H3_EV_H3C_END, h3c->qcc->conn);
	return 0;

 err:
	/* Consider GOAWAY as sent even if not really the case. This will
	 * block future stream opening using H3_REQUEST_REJECTED reset.
	 */
	h3c->id_shut_l = id_goaway;
	h3c->flags |= H3_CF_GOAWAY_SENT;
	TRACE_DEVEL("leaving in error", H3_EV_H3C_END, h3c->qcc->conn);
	return 1;
}

/* Initialize the HTTP/3 context for <qcc> mux.
 * Return 1 if succeeded, 0 if not.
 */
static int h3_init(struct qcc *qcc)
{
	const struct server *srv = objt_server(qcc->conn->target);
	const struct listener *li = objt_listener(qcc->conn->target);
	struct h3c *h3c;

	TRACE_ENTER(H3_EV_H3C_NEW, qcc->conn);

	h3c = pool_alloc(pool_head_h3c);
	if (!h3c) {
		TRACE_ERROR("cannot allocate h3c", H3_EV_H3C_NEW, qcc->conn);
		goto fail_no_h3;
	}

	h3c->qcc = qcc;
	h3c->ctrl_strm = NULL;
	h3c->err = 0;
	h3c->flags = 0;
	h3c->id_shut_l = 0;
	h3c->id_shut_r = 0;
	h3c->prx_counters = NULL;
	h3c->hdng_prf = NULL;

	qcc->ctx = h3c;

	if (srv) {
		h3c->prx_counters = EXTRA_COUNTERS_GET(srv->proxy->extra_counters_be, &h3_stats_module);
		h3c->hdng_prf = srv->hdng_prf;
	}
	else if (li) {
		h3c->prx_counters = EXTRA_COUNTERS_GET(li->bind_conf->frontend->extra_counters_fe, &h3_stats_module);
		h3c->hdng_prf = li->bind_conf->hdng_prf;
	}

	/* "auto": untrusted for non-local otherwise trusted */
	if (!h3c->hdng_prf) {
		const struct sockaddr_storage *src;

		if (!conn_is_back(qcc->conn) && (src = sess_src(qcc->conn->owner)) && is_ip_untrusted(src))
			h3c->hdng_prf = &http_hardening_untrusted;
		else
			h3c->hdng_prf = &http_hardening_trusted;
	}

	LIST_INIT(&h3c->buf_wait.list);

	TRACE_LEAVE(H3_EV_H3C_NEW, qcc->conn);
	return 1;

 fail_no_h3:
	qcc_set_error(qcc, H3_ERR_INTERNAL_ERROR, 1, muxc_tevt_type_internal_err);
	TRACE_DEVEL("leaving on error", H3_EV_H3C_NEW, qcc->conn);
	return 0;
}

/* Open control stream for <ctx> HTTP/3 connection and schedule a SETTINGS
 * frame emission on it.
 *
 * Returns 0 on success. If a transient error was encountered, a positive value
 * is returned, finalize operation should be recalled later. A negative value is
 * used for a fatal error, in this case the connection should be closed.
 */
static int h3_finalize(void *ctx)
{
	struct h3c *h3c = ctx;
	struct qcc *qcc = h3c->qcc;
	struct qcs *qcs = h3c->ctrl_strm;

	TRACE_ENTER(H3_EV_H3C_NEW, qcc->conn);

	if (!qcs) {
		/* RFC 9114 6.2. Unidirectional Streams
		 *
		 * Each endpoint needs to create at least one unidirectional stream for
		 * the HTTP control stream. QPACK requires two additional unidirectional
		 * streams, and other extensions might require further streams.
		 * Therefore, the transport parameters sent by both clients and servers
		 * MUST allow the peer to create at least three unidirectional streams.
		 */
		if (qcc_fctl_avail_streams(qcc, 0) < 3) {
			TRACE_ERROR("peer flow-control limit does not allow control stream creation", H3_EV_H3C_NEW, qcc->conn);
			qcc_set_error(qcc, H3_ERR_GENERAL_PROTOCOL_ERROR, 1,
			              muxc_tevt_type_other_err);
			qcc_report_glitch(qcc, 1);
			goto err;
		}

		qcs = qcc_init_stream_local(qcc, 0);
		if (!qcs) {
			/* Error must be set by qcc_init_stream_local(). */
			BUG_ON(!(qcc->flags & QC_CF_ERRL));
			TRACE_ERROR("cannot init control stream", H3_EV_H3C_NEW, qcc->conn);
			goto err;
		}

		qcs_send_metadata(qcs);
		h3c->ctrl_strm = qcs;
	}

	if (qfctl_sblocked(&qcs->tx.fc) || qfctl_sblocked(&qcs->qcc->tx.fc)) {
		TRACE_STATE("not enough initial credit for control stream", H3_EV_TX_FRAME|H3_EV_TX_SETTINGS, qcs->qcc->conn, qcs);
		goto again;
	}

	/* RFC 9114 7.2.4.2. Initialization
	 *
	 * Endpoints MUST NOT require any data to be
	 * received from the peer prior to sending the SETTINGS frame;
	 * settings MUST be sent as soon as the transport is ready to
	 * send data.
	 */
	if (h3_control_send(qcs, h3c) < 0) {
		qcc_set_error(qcc, H3_ERR_INTERNAL_ERROR, 1, muxc_tevt_type_internal_err);
		goto err;
	}

	TRACE_LEAVE(H3_EV_H3C_NEW, qcc->conn);
	return 0;

 again:
	TRACE_DEVEL("leaving on transient state", H3_EV_H3C_NEW, qcc->conn);
	return 1;

 err:
	TRACE_DEVEL("leaving on error", H3_EV_H3C_NEW, qcc->conn);
	return -1;
}

/* Send a HTTP/3 GOAWAY followed by a CONNECTION_CLOSE_APP. */
static void h3_shutdown(void *ctx)
{
	struct h3c *h3c = ctx;

	TRACE_ENTER(H3_EV_H3C_END, h3c->qcc->conn);

	/* RFC 9114 5.2. Connection Shutdown
	 *
	 * Even when a connection is not idle, either endpoint can decide to
	 * stop using the connection and initiate a graceful connection close.
	 * Endpoints initiate the graceful shutdown of an HTTP/3 connection by
	 * sending a GOAWAY frame.
	 */
	h3_send_goaway(h3c);

	/* RFC 9114 5.2. Connection Shutdown
	 *
	 * An endpoint that completes a
	 * graceful shutdown SHOULD use the H3_NO_ERROR error code when closing
	 * the connection.
	 */
	h3c->qcc->err = quic_err_app(H3_ERR_NO_ERROR);

	TRACE_LEAVE(H3_EV_H3C_END, h3c->qcc->conn);
}

static void h3_release(void *ctx)
{
	struct h3c *h3c = ctx;
	pool_free(pool_head_h3c, h3c);
}

/* Increment the h3 error code counters for <error_code> value */
static void h3_stats_inc_err_cnt(void *ctx, int err_code)
{
	struct h3c *h3c = ctx;

	h3_inc_err_cnt(h3c->prx_counters, err_code);
}

/* Application-specific stream controls for <qcs>, called by the QUIC mux for
 * the mux_sctl_type values it does not handle itself. <output> depends on the
 * request. Returns -1 when not supported.
 */
static int h3_sctl(struct qcs *qcs, enum mux_sctl_type mux_sctl, void *output)
{
	const struct h3s *h3s = qcs->ctx;

	switch (mux_sctl) {
	case MUX_SCTL_GET_HDNG_FOUND:
		if (!h3s)
			return -1;
		*((uint32_t *)output) = h3s->hdng_chk.found;
		return 0;
	case MUX_SCTL_GET_HDNG_FIXED:
		if (!h3s)
			return -1;
		*((uint32_t *)output) = h3s->hdng_chk.fixed;
		return 0;
	default:
		return -1;
	}
}

static void h3_report_susp(void *ctx)
{
	struct h3c *h3c = ctx;
	h3c->qcc->err = quic_err_app(H3_ERR_EXCESSIVE_LOAD);
}

static inline const char *h3_ft_str(uint64_t type)
{
	switch (type) {
	case H3_FT_DATA:         return "DATA";
	case H3_FT_HEADERS:      return "HEADERS";
	case H3_FT_RESERVED_1:   return "RESERVED_1";
	case H3_FT_SETTINGS:     return "SETTINGS";
	case H3_FT_PUSH_PROMISE: return "PUSH_PROMISE";
	case H3_FT_RESERVED_2:   return "RESERVED_2";
	case H3_FT_CANCEL_PUSH:  return "CANCEL_PUSH";
	case H3_FT_GOAWAY:       return "GOAWAY";
	case H3_FT_RESERVED_3:   return "RESERVED_3";
	case H3_FT_RESERVED_4:   return "RESERVED_4";
	case H3_FT_MAX_PUSH_ID:  return "MAX_PUSH_ID";
	default:                 return "_UNKNOWN_";
	}
}

#if defined(USE_TRACE)

/* h3 trace handler */
static void h3_trace(enum trace_level level, uint64_t mask,
                     const struct trace_source *src,
                     const struct ist where, const struct ist func,
                     const void *a1, const void *a2, const void *a3, const void *a4)
{
	const struct connection *conn = a1;
	const struct qcc *qcc   = conn ? conn->ctx : NULL;
	const struct qcs *qcs   = a2;
	const struct h3s *h3s   = qcs ? qcs->ctx : NULL;

	if (!qcc)
		return;

	if (src->verbosity > H3_VERB_CLEAN) {
		chunk_appendf(&trace_buf, " : qcc=%p(F)", qcc);
		if (qcc->conn->handle.qc)
			chunk_appendf(&trace_buf, " qc=%p", qcc->conn->handle.qc);

		if (qcs)
			chunk_appendf(&trace_buf, " qcs=%p(%llu)", qcs, (ull)qcs->id);

		if (h3s && h3s->demux_frame_type != H3_FT_UNINIT) {
			chunk_appendf(&trace_buf, " h3s.dem=%s/%llu",
			              h3_ft_str(h3s->demux_frame_type), (ull)h3s->demux_frame_len);
		}
	}
}

#endif

/* Cancel a request on stream id <id>. This is useful when the client opens a
 * new stream but the MUX has already been released. A STOP_SENDING +
 * RESET_STREAM frames are prepared for emission.
 *
 * Returns 1 on success else 0.
 */
int h3_reject(struct list *out, uint64_t id)
{
	int ret = 0;
	struct quic_frame *ss, *rs;
	const uint64_t app_error_code = H3_ERR_REQUEST_REJECTED;

	TRACE_ENTER(H3_EV_TX_FRAME);

	/* Do not emit rejection for unknown unidirectional stream as it is
	 * forbidden to close some of them (H3 control stream and QPACK
	 * encoder/decoder streams).
	 */
	if (quic_stream_is_uni(id)) {
		ret = 1;
		goto out;
	}

	ss = qc_frm_alloc(QUIC_FT_STOP_SENDING);
	if (!ss) {
		TRACE_ERROR("failed to allocate quic_frame", H3_EV_TX_FRAME);
		goto out;
	}

	ss->stop_sending.id = id;
	ss->stop_sending.app_error_code = app_error_code;

	rs = qc_frm_alloc(QUIC_FT_RESET_STREAM);
	if (!rs) {
		TRACE_ERROR("failed to allocate quic_frame", H3_EV_TX_FRAME);
		qc_frm_free(NULL, &ss);
		goto out;
	}

	rs->reset_stream.id = id;
	rs->reset_stream.app_error_code = app_error_code;
	rs->reset_stream.final_size = 0;

	LIST_APPEND(out, &ss->list);
	LIST_APPEND(out, &rs->list);
	ret = 1;
 out:
	TRACE_LEAVE(H3_EV_TX_FRAME);
	return ret;
}

/* HTTP/3 application layer operations */
const struct qcc_app_ops h3_ops = {
	.alpn        = "h3",

	.init        = h3_init,
	.finalize    = h3_finalize,
	.attach      = h3_attach,
	.rcv_buf     = h3_rcv_buf,
	.snd_buf     = h3_snd_buf,
	.nego_ff     = h3_nego_ff,
	.done_ff     = h3_done_ff,
	.close       = h3_close,
	.lclose      = h3_lclose,
	.detach      = h3_detach,
	.shutdown    = h3_shutdown,
	.inc_err_cnt = h3_stats_inc_err_cnt,
	.report_susp = h3_report_susp,
	.release     = h3_release,
	.strm_reject = h3_reject,
	.sctl        = h3_sctl,
};
