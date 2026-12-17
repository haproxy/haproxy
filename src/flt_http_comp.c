/*
 * Stream filters related variables and functions.
 *
 * Copyright (C) 2015 Qualys Inc., Christopher Faulet <cfaulet@qualys.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 *
 */

#include <haproxy/api.h>
#include <haproxy/cfgparse.h>
#include <haproxy/compression.h>
#include <haproxy/dynbuf.h>
#include <haproxy/filters.h>
#include <haproxy/http.h>
#include <haproxy/http_ana-t.h>
#include <haproxy/http_htx.h>
#include <haproxy/htx.h>
#include <haproxy/list.h>
#include <haproxy/proxy.h>
#include <haproxy/sample.h>
#include <haproxy/stream.h>

#define COMP_STATE_PROCESSING 0x01

const char *http_comp_req_flt_id = "comp-req filter";
const char *http_comp_res_flt_id = "comp-res filter";
const char *http_comp_req_filter_cls_name = "http-comp-req";
const char *http_comp_res_filter_cls_name = "http-comp-res";

struct flt_ops comp_req_ops;
struct flt_ops comp_res_ops;

struct comp_state {
	struct comp_ctx  *comp_ctx;   /* compression context */
	struct comp_algo *comp_algo;  /* compression algorithm if not NULL */
	unsigned int      flags;      /* COMP_STATE_* */
};

/* Pools used to allocate comp_state structs */
DECLARE_STATIC_TYPED_POOL(pool_head_comp_state, "comp_state", struct comp_state);

static int select_compression_request_header(struct comp_state *st,
					     struct stream *s,
					     struct http_msg *msg);
static int select_compression_response_header(struct comp_state *st,
					      struct stream *s,
					      struct http_msg *msg);
static int set_compression_header(struct comp_state *st,
			          struct stream *s,
				  struct http_msg *msg);

static int htx_compression_buffer_init(struct htx *htx, struct buffer *out);
static int htx_compression_buffer_add_data(struct comp_state *st, const char *data, size_t len,
					    struct buffer *out, int dir);
static int htx_compression_buffer_end(struct comp_state *st, struct buffer *out, int end, int dir);

/***********************************************************************/
static int
comp_flt_init(struct proxy *px, struct flt_conf *fconf)
{
	fconf->flags |= FLT_CFG_FL_HTX;
	return 0;
}

static int
comp_strm_init(struct stream *s, struct filter *filter)
{
	struct comp *comp = FLT_CONF(filter);
	struct comp_state *st;

	if (filter->config->id == http_comp_req_flt_id &&
	    (!comp || !comp->algo_req || !(comp->flags & COMP_FL_DIR_REQ)))
		return 0;
	else if (filter->config->id == http_comp_res_flt_id &&
		 (!comp || !comp->algos_res || !(comp->flags & COMP_FL_DIR_RES)))
		return 0;

	st = pool_alloc(pool_head_comp_state);
	if (st == NULL)
		return -1;

	st->comp_algo = NULL;
	st->comp_ctx = NULL;
	st->flags     = 0;
	filter->ctx   = st;

	if (filter->config->id == http_comp_res_flt_id) {
		/* Register post-analyzer on AN_REQ_HTTP_INNER because we must select the
		 * response algorithm from the client's "Accept-Encoding" before the
		 * AN_REQ_FLT_HTTP_HDRS analyzer, so that no decompression filter may have
		 * rewritten that header yet.
		 *
		 * Register post-analyzer on AN_RES_WAIT_HTTP because we need to
		 * analyze response headers before http-response rules execution
		 * to be sure we can use res.comp and res.comp_algo sample
		 * fetches */
		filter->post_analyzers |= (AN_REQ_HTTP_INNER|AN_RES_WAIT_HTTP);
	}
	return 1;
}

static void
comp_strm_deinit(struct stream *s, struct filter *filter)
{
	struct comp_state *st = filter->ctx;

	if (!st)
		return;

	/* release any possible compression context */
	if (st->comp_algo)
		st->comp_algo->end(&st->comp_ctx);
	pool_free(pool_head_comp_state, st);
	filter->ctx = NULL;
}

static void
comp_prepare_compress_request(struct comp_state *st, struct stream *s, struct http_msg *msg)
{
	struct htx *htx = htxbuf(&msg->chn->buf);
	struct http_txn *txn = s->txn.http;
	struct http_hdr_ctx ctx;
	struct comp_type *comp_type;
	unsigned int comp_minsize = 0;
	int ctype = COMP_CT_GENERIC;

	ctx.blk = NULL;
	/* Already compressed, don't bother */
	if (http_find_header(htx, ist("Content-Encoding"), &ctx, 1))
		return;
	/* HTTP < 1.1 should not be compressed */
	if (!(msg->flags & HTTP_MSGF_VER_11) || !(txn->req.flags & HTTP_MSGF_VER_11))
		return;
	comp_type = NULL;

	/* compress only if body size is >= than the min size */
	if (((msg->flags & HTTP_MSGF_CNT_LEN) || htx_msg_ended(htx)) &&
	    ((s->be->comp && (comp_minsize = s->be->comp->minsize_req)) ||
	     (strm_fe(s)->comp && (comp_minsize = strm_fe(s)->comp->minsize_req)))) {
		/* small requests should not be compressed */
		if (chn_prod(msg->chn)->sedesc->kip < comp_minsize)
			goto fail;
	}

	/*
	 * We don't want to compress content-types not listed in the "compression type" directive if any. If no content-type was found but configuration
	 * requires one, we don't compress either. Backend has the priority.
	 */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("Content-Type"), &ctx, 1)) {
		/* text contents may be encoded differently by the algorithm.
		 * Server-sent events only exist in responses, so a client
		 * claiming to send some doesn't get the event content type,
		 * which may cost memory to the algorithm.
		 */
		if (ctx.value.len >= 5 && strncasecmp("text/", ctx.value.ptr, 5) == 0)
			ctype = COMP_CT_TEXT;

		if ((s->be->comp && (comp_type = s->be->comp->types_req)) ||
		    (strm_fe(s)->comp && (comp_type = strm_fe(s)->comp->types_req))) {
			for (; comp_type; comp_type = comp_type->next) {
				if (ctx.value.len >= comp_type->name_len &&
				    strncasecmp(ctx.value.ptr, comp_type->name, comp_type->name_len) == 0)
					/* this Content-Type should be compressed */
					break;
			}
			/* this Content-Type should not be compressed */
			if (comp_type == NULL)
				goto fail;
		}
	}
	else { /* no content-type header */
		if ((s->be->comp && s->be->comp->types_req) ||
		    (strm_fe(s)->comp && strm_fe(s)->comp->types_req))
			goto fail; /* a content-type was required */
	}

	/* limit compression rate */
	if (global.comp_rate_lim > 0)
		if (read_freq_ctr(&global.comp_bps_in) > global.comp_rate_lim)
			goto fail;

	/* limit cpu usage */
	if (th_ctx->idle_pct < compress_min_idle)
		goto fail;

	if (txn->meth == HTTP_METH_HEAD)
		return;
	if (s->be->comp && s->be->comp->algo_req != NULL)
		st->comp_algo = s->be->comp->algo_req;
	else if (strm_fe(s)->comp && strm_fe(s)->comp->algo_req != NULL)
		st->comp_algo = strm_fe(s)->comp->algo_req;
	else
		goto fail; /* no algo selected: nothing to do */

	/* initialize compression */
	if (st->comp_algo->init(&st->comp_ctx, global.tune.comp_maxlevel, ctype) < 0)
		goto fail;

	return;
fail:
	st->comp_algo = NULL;
}

static int
comp_req_http_headers(struct stream *s, struct filter *filter, struct http_msg *msg)
{
	struct comp_state *st = filter->ctx;
	int comp_flags = 0;

	if (!strm_fe(s)->comp && !s->be->comp)
		goto end;

	if (strm_fe(s)->comp)
		comp_flags |= strm_fe(s)->comp->flags;
	if (s->be->comp)
		comp_flags |= s->be->comp->flags;

	if (!(comp_flags & COMP_FL_DIR_REQ))
		goto end;

	if (!(msg->chn->flags & CF_ISRESP)) {
		comp_prepare_compress_request(st, s, msg);
		if (st->comp_algo) {
			if (!set_compression_header(st, s, msg))
				goto end;
			register_data_filter(s, msg->chn, filter);
			st->flags |= COMP_STATE_PROCESSING;
		}
	}

  end:
	return 1;
}

static int
comp_res_http_headers(struct stream *s, struct filter *filter, struct http_msg *msg)
{
	struct comp_state *st = filter->ctx;
	int comp_flags = 0;

	if (!strm_fe(s)->comp && !s->be->comp)
		goto end;

	if (strm_fe(s)->comp)
		comp_flags |= strm_fe(s)->comp->flags;
	if (s->be->comp)
		comp_flags |= s->be->comp->flags;

	if (!(comp_flags & COMP_FL_DIR_RES))
		goto end;

	if (msg->chn->flags & CF_ISRESP) {
		/* Response headers have already been checked in
		 * comp_res_http_post_analyze callback. */
		if (st->comp_algo) {
			if (!set_compression_header(st, s, msg))
				goto end;
			register_data_filter(s, msg->chn, filter);
			st->flags |= COMP_STATE_PROCESSING;
		}
	}

  end:
	return 1;
}

static int
comp_res_http_post_analyze(struct stream *s, struct filter *filter,
                           struct channel *chn, unsigned an_bit)
{
	struct http_txn   *txn = s->txn.http;
	struct http_msg   *msg;
	struct comp_state *st  = filter->ctx;

	if (!strm_fe(s)->comp && !s->be->comp)
		goto end;

	msg = ((chn->flags & CF_ISRESP) ? &txn->rsp : &txn->req);

	if (!(chn->flags & CF_ISRESP) && an_bit == AN_REQ_HTTP_INNER)
		select_compression_request_header(st, s, msg);
	else if ((chn->flags & CF_ISRESP) && an_bit == AN_RES_WAIT_HTTP)
		select_compression_response_header(st, s, msg);

  end:
	return 1;
}

static int
comp_http_payload(struct stream *s, struct filter *filter, struct http_msg *msg,
		  unsigned int offset, unsigned int len, int dir)
{
	struct comp_state *st = filter->ctx;
	struct htx *htx = htxbuf(&msg->chn->buf);
	struct htx_ret htxret = htx_find_offset(htx, offset);
	struct htx_blk *blk, *next;
	struct buffer *out;
	int ret, consumed = 0, to_forward = 0, last = 0, flush;

	blk = htxret.blk;
	offset = htxret.ret;

	for (next = NULL; blk && len; blk = next) {
		enum htx_blk_type type = htx_get_blk_type(blk);
		uint32_t sz = htx_get_blksz(blk);
		struct ist v;

		next = htx_get_next_blk(htx, blk);

		if (!(st->flags & COMP_STATE_PROCESSING))
			goto consume;

		/* The output replaces the input in the HTX, so the chunk must
		 * be as large as the buffer, which may be a large one.
		 */
		out = get_best_trash_chunk(&msg->chn->buf, b_size(&msg->chn->buf));
		if (!out)
			goto error;

		if (htx_compression_buffer_init(htx, out) < 0) {
			msg->chn->flags |= CF_WAKE_WRITE;
			goto end;
		}
		switch (type) {
			case HTX_BLK_DATA:
				/* it is the last data block */
				last = (blk->flags & HTX_BLK_FL_EOM);
				v = htx_get_blk_value(htx, blk);
				v = istadv(v, offset);
				if (v.len > len) {
					last = 0;
					v.len = len;
				}
				if (v.len > b_size(out)) {
					last = 0;
					v.len = b_size(out);
				}

				/* The output only needs to be flushed when no other
				 * DATA block follows in this pass, so that the
				 * client gets everything while we wait for more.
				 * Otherwise zlib keeps the last bits for the next
				 * block, and slz queues the data so that all blocks
				 * of the pass are compressed at once with their
				 * whole context. Both save a synchronization point
				 * per block, which costs up to 5 bytes and closes
				 * the current huffman block.
				 */
				flush = last || v.len == len || !next || htx_get_blk_type(next) != HTX_BLK_DATA;

				ret = htx_compression_buffer_add_data(st, v.ptr, v.len, out, dir);
				if (ret < 0 || (flush && htx_compression_buffer_end(st, out, last, dir) < 0))
					goto error;
				BUG_ON(v.len != ret);

				if (ret == sz && !b_data(out))
					next = htx_remove_blk(htx, blk);
				else {
					blk = htx_replace_blk_value(htx, blk, v, ist2(b_head(out), b_data(out)));
					if (!blk)
						goto error;
					next = htx_get_next_blk(htx, blk);
				}

				len -= ret;
				consumed += ret;
				to_forward += b_data(out);
				if (last) {
					st->flags &= ~COMP_STATE_PROCESSING;

					/* The compression is finished. The EOM flag was
					 * carried by this block. It was lost if the block
					 * was removed and was the last one of the
					 * message. In this case, it must be restored,
					 * adding a NOOP block to support it.
					 */
					if (!htx_msg_ended(htx)) {
						unsigned int data = htx->data;

						htx_set_eom(htx);
						to_forward += htx->data - data;
					}
				}
				break;

			case HTX_BLK_NOOP:
				if (!(blk->flags & HTX_BLK_FL_EOM))
					goto consume;
				__fallthrough;
			case HTX_BLK_TLR:
			case HTX_BLK_EOT:
				if (htx_compression_buffer_end(st, out, 1, dir) < 0)
					goto error;
				if (b_data(out)) {
					struct htx_blk *last = htx_add_last_data(htx, ist2(b_head(out), b_data(out)));
					if (!last)
						goto error;
					blk = htx_get_next_blk(htx, last);
					if (!blk)
						goto error;
					next = htx_get_next_blk(htx, blk);
					to_forward += b_data(out);
				}
				st->flags &= ~COMP_STATE_PROCESSING;
				__fallthrough;

			default:
			  consume:
				sz -= offset;
				if (sz > len)
					sz = len;
				consumed += sz;
				to_forward += sz;
				len -= sz;
				break;
		}

		offset = 0;
	}

  end:
	if (to_forward != consumed)
		flt_update_offsets(filter, msg->chn, to_forward - consumed);

	if (st->comp_ctx && st->comp_ctx->cur_lvl > 0) {
		update_freq_ctr(&global.comp_bps_in, consumed);
		if (s->sess->fe_tgcounters) {
			_HA_ATOMIC_ADD(&s->sess->fe_tgcounters->comp_in[dir], consumed);
			_HA_ATOMIC_ADD(&s->sess->fe_tgcounters->comp_out[dir], to_forward);
		}
		if (s->be_tgcounters) {
			_HA_ATOMIC_ADD(&s->be_tgcounters->comp_in[dir], consumed);
			_HA_ATOMIC_ADD(&s->be_tgcounters->comp_out[dir], to_forward);
		}
		update_freq_ctr(&global.comp_bps_out, to_forward);
	} else {
		if (s->sess->fe_tgcounters)
			_HA_ATOMIC_ADD(&s->sess->fe_tgcounters->comp_byp[dir], consumed);
		if (s->be_tgcounters)
			_HA_ATOMIC_ADD(&s->be_tgcounters->comp_byp[dir], consumed);
	}
	return to_forward;

  error:
	return -1;
}

static int
comp_req_http_payload(struct stream *s, struct filter *filter, struct http_msg *msg,
                      unsigned int offset, unsigned int len)
{
	if (msg->chn->flags & CF_ISRESP)
		return 0;

	return comp_http_payload(s, filter, msg, offset, len, COMP_DIR_REQ);
}

static int
comp_res_http_payload(struct stream *s, struct filter *filter, struct http_msg *msg,
                      unsigned int offset, unsigned int len)
{
	if (!(msg->chn->flags & CF_ISRESP))
		return 0;

	return comp_http_payload(s, filter, msg, offset, len, COMP_DIR_RES);
}

static int
comp_res_http_end(struct stream *s, struct filter *filter,
	          struct http_msg *msg)
{
	struct comp_state *st = filter->ctx;

	if (!(msg->chn->flags & CF_ISRESP) || !st || !st->comp_algo)
		goto end;

	if (strm_fe(s)->mode == PR_MODE_HTTP && s->sess->fe_tgcounters)
		_HA_ATOMIC_INC(&s->sess->fe_tgcounters->p.http.comp_rsp);
	if ((s->flags & SF_BE_ASSIGNED) && (s->be->mode == PR_MODE_HTTP) &&
	    s->be_tgcounters)
		_HA_ATOMIC_INC(&s->be_tgcounters->p.http.comp_rsp);
 end:
	return 1;
}

/***********************************************************************/
static int
set_compression_header(struct comp_state *st, struct stream *s, struct http_msg *msg)
{
	struct htx *htx = htxbuf(&msg->chn->buf);
	struct htx_sl *sl;
	struct http_hdr_ctx ctx, last_vary;
	struct comp_algo *comp_algo;

	sl = http_get_stline(htx);
	if (!sl)
		goto error;

	comp_algo = st->comp_algo;

	/* add "Transfer-Encoding: chunked" header */
	if (!(msg->flags & HTTP_MSGF_TE_CHNK)) {
		if (!http_add_header(htx, ist("Transfer-Encoding"), ist("chunked"), 0))
			goto error;

		/* the start-line may have been moved */
		sl = ASSUME_NONNULL(http_get_stline(htx));
		msg->flags |= HTTP_MSGF_TE_CHNK;
		sl->flags |= (HTX_SL_F_XFER_ENC|HTX_SL_F_CHNK);
	}

	/* remove Content-Length header */
	if (msg->flags & HTTP_MSGF_CNT_LEN) {
		ctx.blk = NULL;
		while (http_find_header(htx, ist("Content-Length"), &ctx, 1))
			http_remove_header(htx, &ctx);
		msg->flags &= ~HTTP_MSGF_CNT_LEN;
		sl->flags &= ~HTX_SL_F_CLEN;
	}

	/* convert "ETag" header to a weak ETag */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("ETag"), &ctx, 1)) {
		if (ctx.value.ptr[0] == '"') {
			/* This a strong ETag. Convert it to a weak one. */
			struct ist v = ist2(trash.area, 0);
			if (istcat(&v, ist("W/"), trash.size) == -1 || istcat(&v, ctx.value, trash.size) == -1)
				goto error;

			if (!http_replace_header_value(htx, &ctx, v, 0))
				goto error;
		}
	}

	/* Add "Vary: Accept-Encoding" header but only if it is not found. */
	ctx.blk = NULL;
	last_vary.blk = NULL;
	while (http_find_header(htx, ist("Vary"), &ctx, 0)) {
		if (isteqi(ctx.value, ist("Accept-Encoding")))
			break;
		last_vary = ctx;
	}
	/* No "Accept-Encoding" value found. */
	if (ctx.blk == NULL) {
		if (last_vary.blk == NULL) {
			/* No Vary header found at all. Add our header */
			if (!http_add_header(htx, ist("Vary"), ist("Accept-Encoding"), 0))
				goto error;
		}
		else  {
			/* At least one Vary header found. Append the value to
			 * the last one.
			 */
			if (!http_append_header_value(htx, &last_vary, ist("Accept-Encoding")))
				goto error;
		}
	}

	/*
	 * Add Content-Encoding header when it's not identity encoding.
	 * RFC 2616 : Identity encoding: This content-coding is used only in the
	 * Accept-Encoding header, and SHOULD NOT be used in the Content-Encoding
	 * header.
	 */
	if (comp_algo->cfg_name_len != 8 || memcmp(comp_algo->cfg_name, "identity", 8) != 0) {
		struct ist v = ist2(comp_algo->ua_name, comp_algo->ua_name_len);

		if (!http_add_header(htx, ist("Content-Encoding"), v, 0))
			goto error;
	}

	chn_prod(msg->chn)->flags |= SC_FL_NO_FASTFWD;
	return 1;

  error:
	st->comp_algo->end(&st->comp_ctx);
	st->comp_algo = NULL;
	return 0;
}

/*
 * Selects a compression algorithm depending on the client request.
 */
static int
select_compression_request_header(struct comp_state *st, struct stream *s, struct http_msg *msg)
{
	struct htx *htx = htxbuf(&msg->chn->buf);
	struct http_hdr_ctx ctx;
	struct comp_algo *comp_algo = NULL;
	struct comp_algo *comp_algo_back = NULL;

	/* Disable compression for older user agents announcing themselves as "Mozilla/4"
	 * unless they are known good (MSIE 6 with XP SP2, or MSIE 7 and later).
	 * See http://zoompf.com/2012/02/lose-the-wait-http-compression for more details.
	 */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("User-Agent"), &ctx, 1) &&
	    ctx.value.len >= 9 &&
	    memcmp(ctx.value.ptr, "Mozilla/4", 9) == 0 &&
	    (ctx.value.len < 31 ||
	     memcmp(ctx.value.ptr + 25, "MSIE ", 5) != 0 ||
	     *(ctx.value.ptr + 30) < '6' ||
	     (*(ctx.value.ptr + 30) == '6' &&
	      (ctx.value.len < 54 || memcmp(ctx.value.ptr + 51, "SV1", 3) != 0)))) {
		st->comp_algo = NULL;
		return 0;
	}

	/* search for the algo in the backend in priority or the frontend */
	if ((s->be->comp && (comp_algo_back = s->be->comp->algos_res)) ||
	    (strm_fe(s)->comp && (comp_algo_back = strm_fe(s)->comp->algos_res))) {
		int best_q = 0;

		ctx.blk = NULL;
		while (http_find_header(htx, ist("Accept-Encoding"), &ctx, 0)) {
			const char *qval;
			int q;
			int toklen;

			/* try to isolate the token from the optional q-value */
			toklen = 0;
			while (toklen < ctx.value.len && HTTP_IS_TOKEN(*(ctx.value.ptr + toklen)))
				toklen++;

			qval = ctx.value.ptr + toklen;
			while (1) {
				while (qval < istend(ctx.value) && HTTP_IS_LWS(*qval))
					qval++;

				if (qval >= istend(ctx.value) || *qval != ';') {
					qval = NULL;
					break;
				}
				qval++;

				while (qval < istend(ctx.value) && HTTP_IS_LWS(*qval))
					qval++;

				if (qval >= istend(ctx.value)) {
					qval = NULL;
					break;
				}
				if (istend(ctx.value) - qval >= 2 && memcmp(qval, "q=", 2) == 0)
					break;

				while (qval < istend(ctx.value) && *qval != ';')
					qval++;
			}

			/* here we have qval pointing to the first "q=" attribute or NULL if not found */
			q = qval ? http_parse_qvalue(qval + 2, istend(ctx.value), NULL) : 1000;

			if (q <= best_q)
				continue;

			for (comp_algo = comp_algo_back; comp_algo; comp_algo = comp_algo->next) {
				if (*(ctx.value.ptr) == '*' ||
				    word_match(ctx.value.ptr, toklen, comp_algo->ua_name, comp_algo->ua_name_len)) {
					st->comp_algo = comp_algo;
					best_q = q;
					break;
				}
			}
		}
	}

	/* remove all occurrences of the header when "compression offload" is set */
	if (st->comp_algo) {
		if ((s->be->comp && (s->be->comp->flags & COMP_FL_OFFLOAD)) ||
		    (strm_fe(s)->comp && (strm_fe(s)->comp->flags & COMP_FL_OFFLOAD))) {
			ctx.blk = NULL;
			while (http_find_header(htx, ist("Accept-Encoding"), &ctx, 1))
				http_remove_header(htx, &ctx);
		}
		return 1;
	}

	/* identity is implicit does not require headers */
	if ((s->be->comp && (comp_algo_back = s->be->comp->algos_res)) ||
	    (strm_fe(s)->comp && (comp_algo_back = strm_fe(s)->comp->algos_res))) {
		for (comp_algo = comp_algo_back; comp_algo; comp_algo = comp_algo->next) {
			if (comp_algo->cfg_name_len == 8 && memcmp(comp_algo->cfg_name, "identity", 8) == 0) {
				st->comp_algo = comp_algo;
				return 1;
			}
		}
	}

	st->comp_algo = NULL;
	return 0;
}

/*
 * Selects a compression algorithm depending of the server response.
 */
static int
select_compression_response_header(struct comp_state *st, struct stream *s, struct http_msg *msg)
{
	struct htx *htx = htxbuf(&msg->chn->buf);
	struct http_txn *txn = s->txn.http;
	struct http_hdr_ctx ctx;
	struct comp_type *comp_type;
	unsigned int comp_minsize = 0;
	int ctype = COMP_CT_GENERIC;

	/* no common compression algorithm was found in request header */
	if (st->comp_algo == NULL)
		goto fail;

	/* compression already in progress */
	if (msg->flags & HTTP_MSGF_COMPRESSING)
		goto fail;

	/* HTTP < 1.1 should not be compressed */
	if (!(msg->flags & HTTP_MSGF_VER_11) || !(txn->req.flags & HTTP_MSGF_VER_11))
		goto fail;

	if (txn->meth == HTTP_METH_HEAD)
		goto fail;

	/* compress 200,201,202,203 responses only */
	if ((txn->status != 200) &&
	    (txn->status != 201) &&
	    (txn->status != 202) &&
	    (txn->status != 203))
		goto fail;

	if (!(msg->flags & HTTP_MSGF_XFER_LEN) || msg->flags & HTTP_MSGF_BODYLESS)
		goto fail;

	/* compress only if body size is >= than the min size */
	if (((msg->flags & HTTP_MSGF_CNT_LEN) || htx_msg_ended(htx)) &&
	    ((s->be->comp && (comp_minsize = s->be->comp->minsize_res)) ||
	     (strm_fe(s)->comp && (comp_minsize = strm_fe(s)->comp->minsize_res)))) {
		/* small responses should not be compressed */
		if (chn_prod(msg->chn)->sedesc->kip < comp_minsize)
			goto fail;
	}

	/* content is already compressed */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("Content-Encoding"), &ctx, 1))
		goto fail;

	/* no compression when Cache-Control: no-transform is present in the message */
	ctx.blk = NULL;
	while (http_find_header(htx, ist("Cache-Control"), &ctx, 0)) {
		if (word_match(ctx.value.ptr, ctx.value.len, "no-transform", 12))
			goto fail;
	}

	/* no compression when ETag is malformed */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("ETag"), &ctx, 1)) {
		if (http_get_etag_type(ctx.value) == ETAG_INVALID)
			goto fail;
	}
	/* no compression when multiple ETags are present
	 * Note: Do not reset ctx.blk!
	 */
	if (http_find_header(htx, ist("ETag"), &ctx, 1))
		goto fail;

	comp_type = NULL;

	/* we don't want to compress multipart content-types, nor content-types that are
	 * not listed in the "compression type" directive if any. If no content-type was
	 * found but configuration requires one, we don't compress either. Backend has
	 * the priority.
	 */
	ctx.blk = NULL;
	if (http_find_header(htx, ist("Content-Type"), &ctx, 1)) {
		if (ctx.value.len >= 9 && strncasecmp("multipart", ctx.value.ptr, 9) == 0)
			goto fail;

		/* text contents may be encoded differently by the algorithm,
		 * and so may server-sent events, which are flushed one at a
		 * time.
		 */
		if (ctx.value.len >= 5 && strncasecmp("text/", ctx.value.ptr, 5) == 0) {
			if (ctx.value.len >= 17 && strncasecmp("event-stream", ctx.value.ptr + 5, 12) == 0)
				ctype = COMP_CT_EVENT;
			else
				ctype = COMP_CT_TEXT;
		}

		if ((s->be->comp && (comp_type = s->be->comp->types_res)) ||
		    (strm_fe(s)->comp && (comp_type = strm_fe(s)->comp->types_res))) {
			for (; comp_type; comp_type = comp_type->next) {
				if (ctx.value.len >= comp_type->name_len &&
				    strncasecmp(ctx.value.ptr, comp_type->name, comp_type->name_len) == 0)
					/* this Content-Type should be compressed */
					break;
			}
			/* this Content-Type should not be compressed */
			if (comp_type == NULL)
				goto fail;
		}
	}
	else { /* no content-type header */
		if ((s->be->comp && s->be->comp->types_res) ||
		    (strm_fe(s)->comp && strm_fe(s)->comp->types_res))
			goto fail; /* a content-type was required */
	}

	/* limit compression rate */
	if (global.comp_rate_lim > 0)
		if (read_freq_ctr(&global.comp_bps_in) > global.comp_rate_lim)
			goto fail;

	/* limit cpu usage */
	if (th_ctx->idle_pct < compress_min_idle)
		goto fail;

	/* initialize compression */
	if (st->comp_algo->init(&st->comp_ctx, global.tune.comp_maxlevel, ctype) < 0)
		goto fail;
	msg->flags |= HTTP_MSGF_COMPRESSING;
	return 1;

  fail:
	st->comp_algo = NULL;
	return 0;
}

/***********************************************************************/
static int
htx_compression_buffer_init(struct htx *htx, struct buffer *out)
{
#if defined(USE_SLZ) && defined(SLZ_MAX_OVERHEAD)
	/* SLZ publishes the room each call needs beyond its input length,
	 * including the stored blocks and the lag of its huffman encoding. All
	 * the DATA blocks of a pass are queued and compressed in a single call
	 * when the last one is flushed, so the call covers at most the whole
	 * buffer, hence the use of its size, which keeps the reserve constant
	 * (52 bytes for buffers up to 64 kB). It is followed by the finish (up
	 * to 14 bytes for the queue, the last block and the gzip trailer) or a
	 * flush (10 bytes), and the gzip header (10 bytes) is sent with the
	 * first output.
	 */
	if (htx_free_space(htx) < 24 + SLZ_MAX_OVERHEAD(htx->size))
		return -1;
#else
	/* output stream requires at least 10 bytes for the gzip header, plus
	 * at least 8 bytes for the gzip trailer (crc+len), plus at most
	 * 5 bytes per 32kB block and 2 bytes to close the stream. This only
	 * covers data sent as stored blocks, and no deflater is guaranteed to
	 * emit less than its input, so the result of htx_replace_blk_value()
	 * must still be checked.
	 */
	if (htx_free_space(htx) < 20 + 5 * ((htx->data + 32767) >> 15))
		return -1;
#endif
	b_reset(out);
	return 0;
}

static int
htx_compression_buffer_add_data(struct comp_state *st, const char *data, size_t len,
				struct buffer *out, int dir)
{

	return st->comp_algo->add_data(st->comp_ctx, data, len, out);
}

static int
htx_compression_buffer_end(struct comp_state *st, struct buffer *out, int end, int dir)
{

	if (end)
		return st->comp_algo->finish(st->comp_ctx, out);
	else
		return st->comp_algo->flush(st->comp_ctx, out);
}


/***********************************************************************/

struct flt_ops comp_req_ops = {
	.init              = comp_flt_init,

	.attach = comp_strm_init,
	.detach = comp_strm_deinit,

	.http_headers          = comp_req_http_headers,
	.http_payload          = comp_req_http_payload,
};

struct flt_ops comp_res_ops = {
	.init              = comp_flt_init,

	.attach = comp_strm_init,
	.detach = comp_strm_deinit,

	.channel_post_analyze  = comp_res_http_post_analyze,

	.http_headers          = comp_res_http_headers,
	.http_payload          = comp_res_http_payload,
	.http_end              = comp_res_http_end,
};

/* returns compression options from <proxy> proxy or allocates them if
 * needed
 *
 * When compression options are created, flags will be set to <defaults>
 *
 * Returns NULL in case of memory error
 */
static inline struct comp *proxy_get_comp(struct proxy *proxy, int defaults)
{
	struct comp    *comp;

	if (proxy->comp == NULL) {
		comp = calloc(1, sizeof(*comp));
		if (unlikely(!comp))
			return NULL;
		comp->flags = defaults;
		proxy->comp = comp;
	}
	return proxy->comp;
}

static int
parse_compression_options(char **args, int section, struct proxy *proxy,
			  const struct proxy *defpx, const char *file, int line,
			  char **err)
{
	struct comp    *comp;
	int ret = 0;
	const char *res;

	/* Algorithms enable their direction unless an explicit direction was set. */
	comp = proxy_get_comp(proxy, 0);
	if (comp == NULL) {
		memprintf(err, "'%s': out of memory.", args[0]);
		ret = -1;
		goto end;
	}

	if (strcmp(args[1], "algo") == 0 || strcmp(args[1], "algo-res") == 0) {
		struct comp_ctx *ctx;
		int              cur_arg = 2;

		if (!*args[cur_arg]) {
			memprintf(err, "parsing [%s:%d] : '%s' expects <algorithm>.",
				  file, line, args[0]);
			ret = -1;
			goto end;
		}
		while (*(args[cur_arg])) {
			int retval = comp_append_algo(&comp->algos_res, args[cur_arg]);
			if (retval) {
				if (retval < 0)
					memprintf(err, "'%s' : '%s' is not a supported algorithm.",
						  args[0], args[cur_arg]);
				else
					memprintf(err, "'%s' : out of memory while parsing algo '%s'.",
						  args[0], args[cur_arg]);
				ret = -1;
				goto end;
			}

			if (proxy->comp->algos_res->init(&ctx, 9, COMP_CT_GENERIC) == 0)
				proxy->comp->algos_res->end(&ctx);
			else {
				memprintf(err, "'%s' : Can't init '%s' algorithm.",
					  args[0], args[cur_arg]);
				ret = -1;
				goto end;
			}
			cur_arg++;
			continue;
		}
		if (!(comp->flags & COMP_FL_DIR_FORCED))
			comp->flags |= COMP_FL_DIR_RES;
	}
	else if (strcmp(args[1], "algo-req") == 0) {
		struct comp_ctx *ctx;
		int retval = comp_append_algo(&comp->algo_req, args[2]);

		if (retval) {
			if (retval < 0)
				memprintf(err, "'%s' : '%s' is not a supported algorithm.",
				    args[0], args[2]);
			else
				memprintf(err, "'%s' : out of memory while parsing algo '%s'.",
				    args[0], args[2]);
			ret = -1;
			goto end;
		}

		if (proxy->comp->algo_req->init(&ctx, 9, COMP_CT_GENERIC) == 0)
			proxy->comp->algo_req->end(&ctx);
		else {
			memprintf(err, "'%s' : Can't init '%s' algorithm.",
			    args[0], args[2]);
			ret = -1;
			goto end;
		}
		if (!(comp->flags & COMP_FL_DIR_FORCED))
			comp->flags |= COMP_FL_DIR_REQ;
	}
	else if (strcmp(args[1], "offload") == 0) {
		if (proxy->cap & PR_CAP_DEF) {
			memprintf(err, "'%s' : '%s' ignored in 'defaults' section.",
				  args[0], args[1]);
			ret = 1;
		}
		comp->flags |= COMP_FL_OFFLOAD;
	}
	else if (strcmp(args[1], "type") == 0 || strcmp(args[1], "type-res") == 0) {
		int cur_arg = 2;

		if (!*args[cur_arg]) {
			memprintf(err, "'%s' expects <type>.", args[0]);
			ret = -1;
			goto end;
		}
		while (*(args[cur_arg])) {
			if (comp_append_type(&comp->types_res, args[cur_arg])) {
				memprintf(err, "'%s': out of memory.", args[0]);
				ret = -1;
				goto end;
			}
			cur_arg++;
			continue;
		}
	}
	else if (strcmp(args[1], "type-req") == 0) {
		int cur_arg = 2;

		if (!*args[cur_arg]) {
			memprintf(err, "'%s' expects <type>.", args[0]);
			ret = -1;
			goto end;
		}
		while (*(args[cur_arg])) {
			if (comp_append_type(&comp->types_req, args[cur_arg])) {
				memprintf(err, "'%s': out of memory.", args[0]);
				ret = -1;
				goto end;
			}
			cur_arg++;
			continue;
		}
	}
	else if (strcmp(args[1], "minsize-req") == 0) {
		if (*(args[2]) == 0) {
			memprintf(err, "'%s' expects an integer argument.", args[1]);
			ret = -1;
			goto end;
		}
		res = parse_size_err(args[2], &comp->minsize_req);
		if (res != NULL) {
			memprintf(err, "unexpected '%s' after size passed to '%s'", res, args[1]);
			ret = -1;
			goto end;
		}
	}
	else if (strcmp(args[1], "minsize-res") == 0) {
		if (*(args[2]) == 0) {
			memprintf(err, "'%s' expects an integer argument.", args[1]);
			ret = -1;
			goto end;
		}
		res = parse_size_err(args[2], &comp->minsize_res);
		if (res != NULL) {
			memprintf(err, "unexpected '%s' after size passed to '%s'", res, args[1]);
			ret = -1;
			goto end;
		}
	}
	else if (strcmp(args[1], "direction") == 0) {
		if (!args[2]) {
			memprintf(err, "'%s' expects 'request', 'response', or 'both'.", args[0]);
			ret = -1;
			goto end;
		}
		if (strcmp(args[2], "request") == 0) {
			comp->flags &= ~COMP_FL_DIR_RES;
			comp->flags |= (COMP_FL_DIR_FORCED | COMP_FL_DIR_REQ);
		} else if (strcmp(args[2], "response") == 0) {
			comp->flags &= ~COMP_FL_DIR_REQ;
			comp->flags |= (COMP_FL_DIR_FORCED | COMP_FL_DIR_RES);
		} else if (strcmp(args[2], "both") == 0)
			comp->flags |= (COMP_FL_DIR_FORCED | COMP_FL_DIR_REQ | COMP_FL_DIR_RES);
		else {
			memprintf(err, "'%s' expects 'request', 'response', or 'both'.", args[0]);
			ret = -1;
			goto end;
		}
	}
	else {
		memprintf(err, "'%s' expects 'algo', 'type', 'direction', 'offload', 'minsize-req' or 'minsize-res'.",
			  args[0]);
		ret = -1;
		goto end;
	}

	if (comp->flags & COMP_FL_DIR_REQ) {
		struct filter_class *cls;

		/* also create the corresponding implicit filter instance.
		 * There is no id nor argument.
		 */
		cls = filter_find_class(http_comp_req_filter_cls_name);
		if (!cls || flt_add_implicit_instance(proxy, cls, NULL, NULL, file, line) < 0) {
			memprintf(err, "'%s' : out of memory.", args[0]);
			ret = -1;
			goto end;
		}
	}

	if (comp->flags & COMP_FL_DIR_RES) {
		struct filter_class *cls;

		/* also create the corresponding implicit filter instance.
		 * There is no id nor argument.
		 */
		cls = filter_find_class(http_comp_res_filter_cls_name);
		if (!cls || flt_add_implicit_instance(proxy, cls, NULL, NULL, file, line) < 0) {
			memprintf(err, "'%s' : out of memory.", args[0]);
			ret = -1;
			goto end;
		}
	}

  end:
	return ret;
}

static int
parse_http_comp_flt(char **args, int *cur_arg, struct proxy *px,
                    struct flt_conf *fconf, char **err, void *private)
{
	struct flt_conf *fconf_res;
	struct comp *comp;

	if (flt_find_conf(px, http_comp_req_flt_id, FLT_SIDE_GLOBAL, NULL, NULL) ||
	    flt_find_conf(px, http_comp_res_flt_id, FLT_SIDE_GLOBAL, NULL, NULL)) {
		memprintf(err, "%s: Proxy supports only one compression filter\n", px->id);
		return -1;
	}

	/* Allocate the compression options now, they will be filled by the
	 * "compression" directives, which may be parsed after this filter
	 * declaration. The filter config keeps a pointer on them, so they
	 * must not be reallocated later.
	 */
	comp = proxy_get_comp(px, 0);
	if (!comp) {
		memprintf(err, "'%s' : out of memory", args[*cur_arg]);
		return -1;
	}

	fconf->id   = http_comp_req_flt_id;
	fconf->name = "comp-req";
	fconf->conf = comp;
	fconf->ops  = &comp_req_ops;

	/* FILTER API prepared a single filter_conf struct as it is meant to
	 * initialize exactly one fconf per keyword, but with the "compression"
	 * filter, for retro-compatibility we want to emulate the historical
	 * behavior which is to compress both requests and responses, so to
	 * emulate that we manually initialize the comp-res filter as well
	 */
	fconf_res = calloc(1, sizeof(*fconf_res));
	if (!fconf_res) {
		memprintf(err, "'%s' : out of memory", args[0]);
		return -1;
	}
	fconf_res->id = http_comp_res_flt_id;
	fconf_res->name = "comp-res";
	fconf_res->conf = comp;
	fconf_res->ops = &comp_res_ops;
	fconf_res->flags = FLT_CFG_FL_EXPLICIT;

	/* manually add the fconf_res to the list because filter API doesn't
	 * know about it
	 */
	flt_conf_add(px, fconf_res);


	(*cur_arg)++;

	return 0;
}

static int
parse_http_comp_req_flt(char **args, int *cur_arg, struct proxy *px,
                        struct flt_conf *fconf, char **err, void *private)
{
	struct comp *comp;

	if (flt_find_conf(px, http_comp_req_flt_id, FLT_SIDE_GLOBAL, NULL, NULL)) {
		memprintf(err, "%s: Proxy supports only one comp-req filter\n", px->id);
		return -1;
	}

	comp = proxy_get_comp(px, 0);
	if (comp == NULL) {
		memprintf(err, "memory failure\n");
		return -1;
	}
	comp->flags |= COMP_FL_DIR_REQ;

	fconf->id   = http_comp_req_flt_id;
	fconf->conf = px->comp;
	fconf->ops  = &comp_req_ops;
	(*cur_arg)++;

	return 0;
}

static int
parse_http_comp_res_flt(char **args, int *cur_arg, struct proxy *px,
                        struct flt_conf *fconf, char **err, void *private)
{
	struct comp *comp;

	if (flt_find_conf(px, http_comp_res_flt_id, FLT_SIDE_GLOBAL, NULL, NULL)) {
		memprintf(err, "%s: Proxy supports only one comp-res filter\n", px->id);
		return -1;
	}

	comp = proxy_get_comp(px, 0);
	if (comp == NULL) {
		memprintf(err, "memory failure\n");
		return -1;
	}
	comp->flags |= COMP_FL_DIR_RES;

	fconf->id   = http_comp_res_flt_id;
	fconf->conf = px->comp;
	fconf->ops  = &comp_res_ops;
	(*cur_arg)++;

	return 0;
}

/* Parse the arguments of a "http-comp-req" filter instance. No argument is
 * expected.
 * Returns 0 on success, < 0 on error.
 */
int http_comp_req_flt_parse_instance(char **args, struct proxy *px, struct filter_instance *inst, char **err)
{
	struct comp *comp;

	if (*args) {
		memprintf(err, "'filter-config %s' : unexpected argument '%s'",
		          http_comp_req_filter_cls_name, args[0]);
		return -1;
	}

	comp = proxy_get_comp(px, 0);
	if (comp == NULL) {
		memprintf(err, "out of memory");
		return -1;
	}
	/* Implicit instances mirror options; they must not restore a direction
	 * removed by a later option or a local defaults override.
	 */
	if (!(inst->flags & FLT_INST_F_IMPLICIT))
		comp->flags |= COMP_FL_DIR_REQ;

	inst->fconf->id   = http_comp_req_flt_id;
	inst->fconf->conf = px->comp;
	inst->fconf->ops  = &comp_req_ops;
	return 0;
}

/* Parse the arguments of a "http-comp-res" filter instance. No argument is
 * expected.
 * Returns 0 on success, < 0 on error.
 */
int http_comp_res_flt_parse_instance(char **args, struct proxy *px, struct filter_instance *inst, char **err)
{
	struct comp *comp;

	if (*args) {
		memprintf(err, "'filter-config %s' : unexpected argument '%s'",
		          http_comp_res_filter_cls_name, args[0]);
		return -1;
	}

	comp = proxy_get_comp(px, 0);
	if (comp == NULL) {
		memprintf(err, "out of memory");
		return -1;
	}
	if (!(inst->flags & FLT_INST_F_IMPLICIT))
		comp->flags |= COMP_FL_DIR_RES;

	inst->fconf->id   = http_comp_res_flt_id;
	inst->fconf->conf = px->comp;
	inst->fconf->ops  = &comp_res_ops;
	return 0;
}

/* Context for http_comp_check_order() */
struct http_comp_check_ctx {
	struct proxy *px;
	int comp_req_seen;
	int comp_res_seen;
};

/* Checks the filter <f> against the compression filters being checked. It
 * is used to know if a compression filter is already declared and to report
 * an explicitly declared cache filter placed after a compression filter on
 * the response. Implicit filters are automatically ordered, so no error is
 * reported for them.
 * Returns non-zero to stop the iteration on error, 0 otherwise.
 */
static int http_comp_check_order(struct flt_conf *f, void *data)
{
	struct http_comp_check_ctx *ctx = data;

	if (f->id == http_comp_req_flt_id) {
		ctx->comp_req_seen = 1;
		return 0;
	}
	if (f->id == http_comp_res_flt_id) {
		ctx->comp_res_seen = 1;
		return 0;
	}
	if (flt_use_legacy_filter(ctx->px) && f->id == cache_store_flt_id &&
	    (f->flags & FLT_CFG_FL_EXPLICIT) && ctx->comp_res_seen) {
		ha_alert("config: %s '%s': unable to enable the compression filter on response "
			 "before any cache filter.\n",
			 proxy_type_str(ctx->px), ctx->px->id);
		return 1;
	}
	return 0;
}

int
check_implicit_http_comp_flt(struct proxy *proxy)
{
	struct flt_conf *fconf;
	struct http_comp_check_ctx ctx = { .px = proxy, .comp_req_seen = 0, .comp_res_seen = 0};
	int err = 0;

	if (proxy->comp == NULL)
		goto end;

	if (flt_foreach_conf(proxy, FLT_SIDE_GLOBAL, http_comp_check_order, &ctx)) {
		err++;
		goto end;
	}

	if ((proxy->comp->flags & COMP_FL_DIR_REQ) && !ctx.comp_req_seen) {
		/* Implicit declaration of the request compression filter is always the
		 * last one. Its final position is forced by
		 * flt_reorder_implicit_conf().
		 */
		fconf = calloc(1, sizeof(*fconf));
		if (!fconf)
			goto out_of_memory;
		fconf->id   = http_comp_req_flt_id;
		fconf->conf = proxy->comp;
		fconf->ops  = &comp_req_ops;
		flt_conf_add(proxy, fconf);
	}
	if ((proxy->comp->flags & COMP_FL_DIR_RES) && !ctx.comp_res_seen) {
		/* Implicit declaration of the response compression filter is always the
		 * last one. Its final position is forced by
		 * flt_reorder_implicit_conf().
		 */
		fconf = calloc(1, sizeof(*fconf));
		if (!fconf)
			goto out_of_memory;
		fconf->id   = http_comp_res_flt_id;
		fconf->conf = proxy->comp;
		fconf->ops  = &comp_res_ops;
		flt_conf_add(proxy, fconf);
	}
 end:
	return err;

 out_of_memory:
	ha_alert("config: %s '%s': out of memory\n", proxy_type_str(proxy), proxy->id);
	err++;
	goto end;
}

/*
 * boolean, returns true if compression is used (either gzip or deflate) in the
 * response.
 */
static int
smp_fetch_res_comp(const struct arg *args, struct sample *smp, const char *kw,
		   void *private)
{
	struct http_txn *txn = smp->strm ? smp->strm->txn.http : NULL;

	smp->data.type = SMP_T_BOOL;
	smp->data.u.sint = (txn && (txn->rsp.flags & HTTP_MSGF_COMPRESSING));
	return 1;
}

/*
 * string, returns algo
 */
static int
smp_fetch_res_comp_algo(const struct arg *args, struct sample *smp,
			const char *kw, void *private)
{
	struct http_txn   *txn = smp->strm ? smp->strm->txn.http : NULL;
	struct filter     *filter;
	struct comp_state *st;

	if (!txn || !(txn->rsp.flags & HTTP_MSGF_COMPRESSING))
		return 0;

	list_for_each_entry(filter, &strm_flt(smp->strm)->filters, list) {
		if (FLT_ID(filter) != http_comp_res_flt_id)
			continue;

		if (!(st = filter->ctx))
			break;

		smp->data.type = SMP_T_STR;
		smp->flags = SMP_F_CONST;
		smp->data.u.str.area = st->comp_algo->cfg_name;
		smp->data.u.str.data = st->comp_algo->cfg_name_len;
		return 1;
	}
	return 0;
}

/* Declare the config parser for "compression" keyword */
static struct cfg_kw_list cfg_kws = {ILH, {
		{ CFG_LISTEN, "compression", parse_compression_options },
		{ 0, NULL, NULL },
	}
};

INITCALL1(STG_REGISTER, cfg_register_keywords, &cfg_kws);

/* Declare the filter parser for "compression" keyword */
static struct flt_kw_list filter_kws = { "COMP", { }, {
		{ "compression", parse_http_comp_flt, NULL },
		{ "comp-req", parse_http_comp_req_flt, NULL },
		{ "comp-res", parse_http_comp_res_flt, NULL },
		{ NULL, NULL, NULL },
	}
};

INITCALL1(STG_REGISTER, flt_register_keywords, &filter_kws);

/* Note: must not be declared <const> as its list will be overwritten */
static struct sample_fetch_kw_list sample_fetch_keywords = {ILH, {
		{ "res.comp",      smp_fetch_res_comp,      0, NULL, SMP_T_BOOL, SMP_USE_HRSHP },
		{ "res.comp_algo", smp_fetch_res_comp_algo, 0, NULL, SMP_T_STR, SMP_USE_HRSHP },
		{ /* END */ },
	}
};

INITCALL1(STG_REGISTER, sample_register_fetches, &sample_fetch_keywords);
