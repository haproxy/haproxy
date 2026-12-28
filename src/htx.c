/*
 * internal HTTP message
 *
 * Copyright 2018 HAProxy Technologies, Christopher Faulet <cfaulet@haproxy.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 *
 */

#include <haproxy/chunk.h>
#include <haproxy/dynbuf.h>
#include <haproxy/global.h>
#include <haproxy/htx.h>
#include <haproxy/net_helper.h>

struct htx htx_empty = { .size = 0, .data = 0, .head  = -1, .tail = -1, .first = -1 };

/* Runs some quic consistency checks on an HTX buffer based on the owning
 * buffer, mainly sizes and offsets. It does not walk over blocks though.
 * Its valid to pass an empty buffer (e.g. at release points).
 */
void htx_check(const struct htx *htx, const struct buffer *buf)
{
	size_t capacity;

	/* first check the buffer */
	BUG_ON(!buf, "HTX buffer is null");

	if (b_is_null(buf))
		return;

	/* check the buffer. Note, we can't use b_check() here because the
	 * buffer pools are not necessarily created yet.
	 */
	if (unlikely(!buf->area || buf->data > buf->size ||
		     buf->head >= buf->size ||
		     buf->size < sizeof(struct htx)))
		ABORT_NOW("invalid buffer for HTX");

	/* now check that HTX is OK */
	BUG_ON(!htx, "HTX is null");
	BUG_ON((char *)htx != b_orig(buf), "HTX not in buffer");
	BUG_ON(htx->flags & ~HTX_FL_ALL_FLAGS, "corrupted HTX flags");

	capacity = b_size(buf) - sizeof(*htx);
	BUG_ON(capacity > UINT32_MAX, "HTX too large");
	BUG_ON(capacity != htx->size, "HTX size mismatch");
	BUG_ON(htx->data > htx->size, "HTX data overflow");
	BUG_ON(htx->hdrs_data > htx->data, "HTX hdrs_data overflow");

	if (htx->head == -1) {
		/* empty HTX */
		if (unlikely(htx->tail != -1 || htx->first != -1 ||
		             htx->data || htx->hdrs_data ||
		             htx->tail_addr || htx->head_addr || htx->end_addr))
			ABORT_NOW("invalid empty HTX state");
		return;
	}

	/* htx not empty */
	if (unlikely(htx->head < 0 || htx->tail < htx->head || !htx->data ||
	             (htx->first != -1 && (htx->first < htx->head || htx->first > htx->tail))))
		ABORT_NOW("invalid HTX block positions");
}


struct htx_blk *__htx_add_data_type_atonce(struct htx *htx, struct ist data, enum htx_blk_type type);

/* tests show that 63% of these calls are for 64-bit chunks, so better avoid calling
 * memcpy() for that!
 */
static inline __attribute__((always_inline)) void htx_memcpy(void *dst, void *src, size_t len)
{
	if (likely(len == 8))
		write_u64(dst, read_u64(src));
	else
		memcpy(dst, src, len);
}

/* Retruns 1 if the headers size with addition of <len> exceeds the maximum size
 * allowed for headers.
 */
static inline __attribute__((always_inline)) int htx_hdrs_too_big(const struct htx *htx, int32_t len)
{
	return (sizeof(struct htx) + htx->hdrs_data + len > global.tune.bufsize);
}

/* Defragments an HTX message. It removes unused blocks and unwraps the payloads
 * part. A temporary buffer is used to do so. This function never fails. Most of
 * time, we need keep a ref on a specific HTX block. Thus is <blk> is set, the
 * pointer on its new position, after defrag, is returned. If <blk> is a DATA
 * block, no merge with any previous nor next DATA block is performed. In
 * addition, if the size of the block must be altered, <blkinfo> info must be
 * provided (!= 0). But in this case, it remains the caller responsibility to
 * update the block content.
 */
struct htx_blk *htx_defrag(struct htx *htx, struct htx_blk *blk, uint32_t blkinfo)
{
	struct buffer *chunk = get_trash_chunk_sz(htx->size+sizeof(struct htx));
	struct htx *tmp = htxbuf(chunk);
	struct htx_blk *newblk, *oldblk;
	enum htx_blk_type type;
	uint32_t old, blkpos;
	uint32_t blksz;

	if (htx->head == -1)
		return NULL;

	blkpos = -1;

	tmp->size = htx->size;
	tmp->data = 0;

	/* start from the head */
	for (old = htx_get_head(htx); old != -1; old = htx_get_next(htx, old)) {
		oldblk = htx_get_blk(htx, old);
		if (htx_get_blk_type(oldblk) == HTX_BLK_UNUSED)
			continue;

		type = htx_get_blk_type(oldblk);
		blksz = htx_get_blksz(oldblk);
		switch (type) {
			case HTX_BLK_DATA:
			case HTX_BLK_RAW_DATA:
				if (blk != oldblk &&
				    (blkpos == (uint32_t)-1 || htx_get_tail(tmp) != (int32_t)blkpos)) {
					newblk = __htx_add_data_type_atonce(tmp, htx_get_blk_value(htx, oldblk), type);
					break;
				}
				__fallthrough;
			default:
				if (blk == oldblk && blkinfo) {
					newblk = __htx_add_blk(tmp, type, __htx_blkinfo_size(blkinfo));
					newblk->info = blkinfo;
				}
				else {
					newblk = __htx_add_blk(tmp, type, blksz);
					newblk->info = oldblk->info;
				}
				htx_memcpy(htx_get_blk_ptr(tmp, newblk), htx_get_blk_ptr(htx, oldblk), blksz);
				break;
		};
		newblk->flags |= oldblk->flags;

		/* update the start-line position */
		if (htx->first == old)
			tmp->first = htx_get_blk_pos(tmp, newblk);

		/* if <blk> is defined, save its new position */
		if (blk == oldblk)
			blkpos = htx_get_blk_pos(tmp, newblk);
	}

	htx->data = tmp->data;
	if (htx->first != -1)
		htx->first = tmp->first;
	htx->head = tmp->head;
	htx->tail = tmp->tail;
	htx->head_addr = tmp->head_addr;
	htx->end_addr = tmp->end_addr;
	htx->tail_addr = tmp->tail_addr;
	htx->flags &= ~(HTX_FL_FRAGMENTED|HTX_FL_UNORDERED);
	htx_memcpy((void *)htx->blocks, (void *)tmp->blocks, htx->size);

	return ((blkpos == -1) ? NULL : htx_get_blk(htx, blkpos));
}

/* Degragments HTX blocks of an HTX message. Payloads part is keep untouched
 * here. This function will move back all blocks starting at the position 0,
 * removing unused blocks. It must never be called with an empty message.
 */
static void htx_defrag_blks(struct htx *htx)
{
	int32_t pos, new;

	new = 0;
	for (pos = htx_get_head(htx); pos != -1; pos = htx_get_next(htx, pos)) {
		struct htx_blk *posblk, *newblk;

		if (pos == new) {
			new++;
			continue;
		}

		posblk = htx_get_blk(htx, pos);
		if (htx_get_blk_type(posblk) == HTX_BLK_UNUSED)
			continue;

		if (htx->first == pos)
			htx->first = new;
		newblk = htx_get_blk(htx, new++);
		newblk->info = posblk->info;
		newblk->addr = posblk->addr;
		newblk->flags = posblk->flags;
	}
	BUG_ON(!new);
	htx->head = 0;
	htx->tail = new - 1;
}

/* Reserves a new block in the HTX message <htx> with a content of <blksz>
 * bytes. If there is not enough space, NULL is returned. Otherwise the reserved
 * block is returned and the HTX message is updated. Space for this new block is
 * reserved in the HTX message. But it is the caller responsibility to set right
 * info in the block to reflect the stored data.
 *
 * <blksz> must never be 0: a block of any type must never be empty. Special
 * blocks (EOH, EOT, NOOP) are created with a size of 1 for this reason. The
 * single entry point for block creation, __htx_add_blk(), enforces this
 * invariant.
 */
static struct htx_blk *htx_reserve_nxblk(struct htx *htx, uint32_t blksz)
{
	struct htx_blk *blk;
	uint32_t tail, headroom, tailroom;

	/* A block descriptor must always be reserved, even for a zero-sized
	 * block. htx_free_data_space() returns 0 when there is not even enough
	 * room for a descriptor, so it cannot be used alone here: a zero-sized
	 * block would pass the test and a descriptor would then be placed
	 * outside of the blocks table, overwriting the payload.
	 */
	if (blksz > htx_free_data_space(htx) ||
	    htx_free_space(htx) < sizeof(struct htx_blk))
		return NULL; /* full */

	if (htx->head == -1) {
		/* Empty message */
		htx->head = htx->tail = htx->first = 0;
		blk = htx_get_blk(htx, htx->tail);
		blk->addr = 0;
		blk->flags = HTX_BLK_FL_NONE;
		htx->data = blksz;
		htx->tail_addr = blksz;
		return blk;
	}

	/* Find the block's position. First, we try to get the next position in
	 * the message, increasing the tail by one. If this position is not
	 * available with some holes, we try to defrag the blocks without
	 * touching their payload. If it is impossible, we fully defrag the
	 * message.
	 */
	tail = htx->tail + 1;
	if (htx_pos_to_addr(htx, tail) >= htx->tail_addr)
		;
	else if (htx->head > 0) {
		htx_defrag_blks(htx);
		tail = htx->tail + 1;
	}
	else
		goto defrag;

	/* Now, we have found the block's position. Try to find where to put its
	 * payload. The free space is split in two areas:
	 *
	 *   * The free space in front of the blocks table. This one is used if and
	 *     only if the other one was not used yet.
	 *
	 *   * The free space at the beginning of the message. Once this one is
	 *     used, the other one is never used again, until the next defrag.
	 */
	headroom = (htx->end_addr - htx->head_addr);
	tailroom = (!htx->head_addr ? htx_pos_to_addr(htx, tail) - htx->tail_addr : 0);
	BUG_ON((int32_t)headroom < 0);
	BUG_ON((int32_t)tailroom < 0);

	if (blksz <= tailroom) {
		blk = htx_get_blk(htx, tail);
		blk->addr = htx->tail_addr;
		htx->tail_addr += blksz;
	}
	else if (blksz <= headroom) {
		blk = htx_get_blk(htx, tail);
		blk->addr = htx->head_addr;
		htx->head_addr += blksz;
	}
	else {
	  defrag:
		/* need to defragment the message before inserting upfront */
		htx_defrag(htx, NULL, 0);
		tail = htx->tail + 1;
		BUG_ON(htx_pos_to_addr(htx, tail) < htx->tail_addr + blksz);
		blk = htx_get_blk(htx, tail);
		blk->addr = htx->tail_addr;
		htx->tail_addr += blksz;
	}

	htx->tail  = tail;
	htx->data += blksz;
	/* Set first position if not already set */
	if (htx->first == -1)
		htx->first = tail;

	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);

	return blk;
}

/* Prepares the block to an expansion of its payload. The payload will be
 * expanded by <delta> bytes and we need find where this expansion will be
 * performed. It can be a compression if <delta> is negative. This function only
 * updates all addresses. The caller have the responsibility to perform the
 * expansion and update the block and the HTX message accordingly. No error must
 * occur. It returns following values:
 *
 *  0: The expansion cannot be performed, there is not enough space.
 *
 *  1: the expansion must be performed in place, there is enough space after
 *      the block's payload to handle it. This is especially true if it is a
 *      compression and not an expansion.
 *
 *  2: the block's payload must be moved at the new block address before doing
 *     the expansion.
 *
 *  3: the HTX message message must be defragmented
 */
static int htx_prepare_blk_expansion(struct htx *htx, struct htx_blk *blk, int32_t delta)
{
	uint32_t sz, tailroom, headroom;
	int ret = 3;

	BUG_ON(htx->head == -1);

	headroom = (htx->end_addr - htx->head_addr);
	tailroom = (htx_pos_to_addr(htx, htx->tail) - htx->tail_addr);
	BUG_ON((int32_t)headroom < 0);
	BUG_ON((int32_t)tailroom < 0);

	sz = htx_get_blksz(blk);
	if (delta <= 0) {
		/* It is a compression, it can be performed in place */
		if (blk->addr+sz == htx->tail_addr)
			htx->tail_addr += delta;
		else if (blk->addr+sz == htx->head_addr)
			htx->head_addr += delta;
		ret = 1;
	}
	else if (delta > htx_free_space(htx)) {
		/* There is not enough space to handle the expansion */
		ret = 0;
	}
	else if (blk->addr+sz == htx->tail_addr) {
		/* The block's payload is just before the tail room */
		if (delta < tailroom) {
			/* Expand the block's payload */
			htx->tail_addr += delta;
			ret = 1;
		}
		else if ((sz + delta) < headroom) {
			uint32_t oldaddr = blk->addr;

			/* Move the block's payload into the headroom */
			blk->addr = htx->head_addr;
			htx->tail_addr -= sz;
			htx->head_addr += sz + delta;
			if (oldaddr == htx->end_addr) {
				if (htx->end_addr == htx->tail_addr) {
					htx->tail_addr = htx->head_addr;
					htx->head_addr = htx->end_addr = 0;
				}
				else
					htx->end_addr += sz;
			}
			ret = 2;
		}
	}
	else if (blk->addr+sz == htx->head_addr) {
		/* The block's payload is just before the head room */
		if (delta < headroom) {
			/* Expand the block's payload */
			htx->head_addr += delta;
			ret = 1;
		}
	}
	else {
		/* The block's payload is not at the rooms edge */
		if (!htx->head_addr && sz+delta < tailroom) {
			/* Move the block's payload into the tailroom */
			if (blk->addr == htx->end_addr)
				htx->end_addr += sz;
			blk->addr = htx->tail_addr;
			htx->tail_addr += sz + delta;
			ret = 2;
		}
		else if (sz+delta < headroom) {
			/* Move the block's payload into the headroom */
			if (blk->addr == htx->end_addr)
				htx->end_addr += sz;
			blk->addr = htx->head_addr;
			htx->head_addr += sz + delta;
			ret = 2;
		}
	}
	/* Otherwise defrag the HTX message */

	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);
	return ret;
}

/* Adds a new block of type <type> in the HTX message <htx>. Its content size is
 * passed but it is the caller responsibility to do the copy.
 *
 * This is the unsafe version. It does not check the message was not already
 * ended. It must only be used by the HTX API itself, to temporarily add a block
 * after the one carrying the EOM flag, before moving it at the right place. Any
 * other caller must use htx_add_blk() instead.
 *
 * A block of any type must never be empty: <blksz> must never be 0.
 */
struct htx_blk *__htx_add_blk(struct htx *htx, enum htx_blk_type type, uint32_t blksz)
{
	struct htx_blk *blk;

	BUG_ON(blksz >= 256 << 20);
	if (unlikely(!blksz))
		return NULL;
	if (unlikely(type < HTX_BLK_EOH && htx_hdrs_too_big(htx, blksz)))
		return NULL;
	blk = htx_reserve_nxblk(htx, blksz);
	if (!blk)
		return NULL;
	BUG_ON(blk->addr > htx->size);

	blk->flags = HTX_BLK_FL_NONE;
	blk->info = (type << 28);
	if (type < HTX_BLK_EOH)
		htx->hdrs_data += blksz;
	return blk;
}

/* Adds a new block of type <type> in the HTX message <htx>. Its content size is
 * passed but it is the caller responsibility to do the copy.
 *
 * Nothing must be added in a message already ended. Otherwise HTTP data and
 * tunneled data could be mixed. The message must be fully consumed first.
 */
struct htx_blk *htx_add_blk(struct htx *htx, enum htx_blk_type type, uint32_t blksz)
{
	/* Only tunneled data may be added in a message already ended */
	BUG_ON(htx_msg_ended(htx) && type != HTX_BLK_RAW_DATA);
	return __htx_add_blk(htx, type, blksz);
}

/* Removes the block <blk> from the HTX message <htx>. The function returns the
 * block following <blk> or NULL if <blk> is the last block or the last inserted
 * one.
 */
struct htx_blk *htx_remove_blk(struct htx *htx, struct htx_blk *blk)
{
	struct htx_blk *prevblk, *nextblk;
	enum htx_blk_type type;
	uint32_t pos, addr, sz;

	BUG_ON(!blk || htx->head == -1);

	/* This is the last block in use */
	if (htx->head == htx->tail) {
		uint32_t flags = (htx->flags & ~HTX_FL_FRAGMENTED); /* Preserve flags except FRAGMENTED */

		htx_reset(htx);
		htx->flags = flags; /* restore flags */
		return NULL;
	}

	/* Get prev and next blocks, skipping all UNUSED blocks.
	 *   <prevblk> may NULL if the head is removed otherwise it must exists
	 *   <nextblk> may NULL if the tail is removed otherwise it must exists
	 */
	prevblk = htx_get_prev_blk(htx, blk);
	nextblk = htx_get_next_blk(htx, blk);

	/* There is at least 2 used blocks, so (head != tail and tail > 0) */

	type = htx_get_blk_type(blk);
	pos  = htx_get_blk_pos(htx, blk);
	sz   = htx_get_blksz(blk);
	addr = blk->addr;
	if (type != HTX_BLK_UNUSED) {
		/* Mark the block as unused, decrement allocated size */
		if (type < HTX_BLK_EOH)
			htx->hdrs_data -= sz;
		htx->data -= htx_get_blksz(blk);
		blk->flags = HTX_BLK_FL_NONE;
		blk->info = ((uint32_t)HTX_BLK_UNUSED << 28);
	}


	if (pos == htx->head) {
		/* move the head forward */
		BUG_ON_HOT(prevblk != NULL || nextblk == NULL);
		htx->head = htx_get_blk_pos(htx, nextblk);
	}
	else if (pos == htx->tail) {
		/* remove the tail */
		BUG_ON_HOT(prevblk == NULL || nextblk != NULL);
		htx->tail = htx_get_blk_pos(htx, prevblk);
		goto end;
	}
	else
		htx->flags |= HTX_FL_FRAGMENTED;

  end:
	if (pos == htx->first)
		htx->first = (nextblk ? htx_get_blk_pos(htx, nextblk) : -1);

	if (htx->head == htx->tail) {
		/* If there is just one block in the HTX message, free space can
		 * be adjusted. This operation could save some defrags. */
		struct htx_blk *lastblk = htx_get_blk(htx, htx->tail);

		htx->head_addr = 0;
		htx->end_addr = lastblk->addr;
		htx->tail_addr = lastblk->addr+htx->data;
	}
	else {
		if (addr+sz == htx->tail_addr)
			htx->tail_addr = addr;
		else if (addr+sz == htx->head_addr)
			htx->head_addr = addr;
		if (addr == htx->end_addr) {
			if (htx->tail_addr == htx->end_addr) {
				htx->tail_addr = htx->head_addr;
				htx->head_addr = htx->end_addr = 0;
			}
			else
				htx->end_addr += sz;
		}
	}

	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);
	return nextblk;
}

/* Looks for the HTX block containing the offset <offset>, starting at the HTX
 * message's head. The function returns an htx_ret with the found HTX block and
 * the position inside this block where the offset is. If the offset <offset> is
 * outside of the HTX message, htx_ret.blk is set to NULL.
 */
struct htx_ret htx_find_offset(struct htx *htx, uint32_t offset)
{
	struct htx_blk *blk;
	struct htx_ret htxret = { .blk = NULL, .ret = 0 };

	if (offset >= htx->data)
		return htxret;

	for (blk = htx_get_head_blk(htx); blk && offset; blk = htx_get_next_blk(htx, blk)) {
		uint32_t sz = htx_get_blksz(blk);

		if (offset < sz)
			break;
		offset -= sz;
	}
	htxret.blk = blk;
	htxret.ret = offset;
	return htxret;
}

/* Removes all blocks after the one containing the offset <offset>. This last
 * one may be truncated if it is a DATA block.
 */
void htx_truncate(struct htx *htx, uint32_t offset)
{
	struct htx_blk *blk;
	struct htx_ret htxret = htx_find_offset(htx, offset);

	blk = htxret.blk;
	if (blk && htxret.ret && htx_is_data_type(htx_get_blk_type(blk))) {
		/* The block is truncated, so it cannot carry the EOM flag
		 * anymore: the message is not complete.
		 */
		htx_change_blk_value_len(htx, blk, htxret.ret);
		blk->flags &= ~HTX_BLK_FL_EOM;
		blk = htx_get_next_blk(htx, blk);
	}
	while (blk)
		blk = htx_remove_blk(htx, blk);
}

/* Removes all blocks after <blk>, excluding it. if <blk> is NULL, all blocks
 * are removed.
 */
void htx_truncate_blk(struct htx *htx, struct htx_blk *blk)
{
	if (!blk) {
		htx_drain(htx, htx->data);
		return;
	}
	for (blk = htx_get_next_blk(htx, blk); blk; blk = htx_remove_blk(htx, blk));
}

/* Drains <count> bytes from the HTX message <htx>. If the last block is a DATA
 * block, it will be cut if necessary. Others blocks will be removed at once if
 * <count> is large enough. The function returns an htx_ret with the first block
 * remaining in the message and the amount of data drained. If everything is
 * removed, htx_ret.blk is set to NULL.
 */
struct htx_ret htx_drain(struct htx *htx, uint32_t count)
{
	struct htx_blk *blk;
	struct htx_ret htxret = { .blk = NULL, .ret = 0 };

	if (count == htx->data) {
		 /* Preserve flags except FRAGMENTED and UNORDERED */
		uint32_t flags = (htx->flags & ~(HTX_FL_FRAGMENTED|HTX_FL_UNORDERED));

		htx_reset(htx);
		htx->flags = flags; /* restore flags */
		htxret.ret = count;
		return htxret;
	}

	blk = htx_get_head_blk(htx);
	while (count && blk) {
		uint32_t sz = htx_get_blksz(blk);
		enum htx_blk_type type = htx_get_blk_type(blk);

		if (sz > count) {
			if (htx_is_data_type(type)) {
				htx_cut_data_blk(htx, blk, count);
				htxret.ret += count;
			}
			break;
		}
		count -= sz;
		htxret.ret += sz;
		blk = htx_remove_blk(htx, blk);
	}
	htxret.blk = blk;

	return htxret;
}

/* Tries to append data to the last inserted block, if the type matches and if
 * there is enough space to take it all. If the space wraps, the buffer is
 * defragmented and a new block is inserted. If an error occurred, NULL is
 * returned. Otherwise, on success, the updated block (or the new one) is
 * returned. Due to its nature this function can be expensive and should be
 * avoided whenever possible.
 *
 * This is the unsafe version. It does not check the message was not already
 * ended. It must only be used by the HTX API itself, to temporarily add a block
 * after the one carrying the EOM flag, before moving it at the right place. Any
 * other caller must use htx_add_data_type_atonce() instead.
 *
 * Nothing is added when <data> is empty: an empty DATA or RAW_DATA block must
 * never be created (see __htx_add_blk()). NULL is returned in this case.
 */
struct htx_blk *__htx_add_data_type_atonce(struct htx *htx, struct ist data, enum htx_blk_type type)
{
	struct htx_blk *blk, *tailblk;
	void *ptr;
	uint32_t sz, tailroom, headroom;
	uint32_t flags = 0;

	BUG_ON(!htx_is_data_type(type));

	if (!data.len)
		return NULL;

	if (htx->head == -1)
		goto add_new_block;

	/* Not enough space to store data */
	if (data.len > htx_free_data_space(htx))
		return NULL;

	/* get the tail block and its size */
	tailblk = htx_get_tail_blk(htx);
	if (tailblk == NULL)
		goto add_new_block;
	sz = htx_get_blksz(tailblk);

	/* Don't try to append data if the last inserted block is not of the
	 * same type or if it is the end of the message */
	if (tailblk->flags & HTX_BLK_FL_EOM)
		goto add_new_block;
	if (htx_get_blk_type(tailblk) != type) {
		/* A NOOP block may be found anywhere, so it does not make the
		 * message unordered.
		 */
		if (htx_get_blk_type(tailblk) > type && htx_get_blk_type(tailblk) != HTX_BLK_NOOP)
			flags |= HTX_FL_UNORDERED;
		goto add_new_block;
	}

	/*
	 * Same type and enough space: append data
	 */
	headroom = (htx->end_addr - htx->head_addr);
	tailroom = (htx_pos_to_addr(htx, htx->tail) - htx->tail_addr);
	BUG_ON((int32_t)headroom < 0);
	BUG_ON((int32_t)tailroom < 0);

	if (tailblk->addr+sz == htx->tail_addr) {
		if (data.len <= tailroom)
			goto append_data;
		else if (!htx->head_addr) {
			/* Not enough space in tailroom: Defrag instead of wrapping */
		}
	}
	else if (tailblk->addr+sz == htx->head_addr && data.len <= headroom)
		goto append_data;

	/* Unable to append data in the DATA block, defrag the message first and append data */
	htx_defrag(htx, NULL, 0);
	tailblk = htx_get_tail_blk(htx);
	if (tailblk == NULL)
		goto add_new_block;
	sz = htx_get_blksz(tailblk);
	if (sz + data.len >= (256 << 20))
		goto add_new_block;

  append_data:
	/* Append data and update the block itself */
	ptr = htx_get_blk_ptr(htx, tailblk);
	htx_memcpy(ptr+sz, data.ptr, data.len);
	htx_change_blk_value_len(htx, tailblk, sz+data.len);
	blk = tailblk;
	goto end;

  add_new_block:
	blk = __htx_add_blk(htx, type, data.len);
	if (!blk)
		return NULL;
	blk->info += data.len;
	htx_memcpy(htx_get_blk_ptr(htx, blk), data.ptr, data.len);
	htx->flags |= flags;

  end:
	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);
	return blk;
}

/* Tries to append data of type <type> to the last inserted block, if the type
 * matches and if there is enough space to take it all. If the space wraps, the
 * buffer is defragmented and a new block is inserted. If an error occurred,
 * NULL is returned. Otherwise, on success, the updated block (or the new one)
 * is returned.
 *
 * Only tunneled data may be added in a message already ended. Otherwise HTTP
 * data and tunneled data could be mixed. The message must be fully consumed
 * first.
 */
struct htx_blk *htx_add_data_type_atonce(struct htx *htx, struct ist data, enum htx_blk_type type)
{
	BUG_ON(!htx_is_data_type(type));

	/* Only tunneled data may be added in a message already ended */
	BUG_ON(htx_msg_ended(htx) && type != HTX_BLK_RAW_DATA);

	return __htx_add_data_type_atonce(htx, data, type);
}

/* Tries to append HTTP data to the last inserted block. See
 * htx_add_data_type_atonce() for details.
 */
struct htx_blk *htx_add_data_atonce(struct htx *htx, struct ist data)
{
	return htx_add_data_type_atonce(htx, data, HTX_BLK_DATA);
}

/* Replaces a value part of a block by a new one. The new part can be smaller or
 * larger than the old one. This function works for any kind of block with
 * attached data. It returns the new block on success, otherwise it returns
 * NULL.
 *
 * A block of any type must never be emptied: NULL is returned if the
 * replacement removes all the data of the block. The caller must remove the
 * block with htx_remove_blk(), taking care of the EOM flag, if the removed
 * block was carrying it.
 */
struct htx_blk *htx_replace_blk_value(struct htx *htx, struct htx_blk *blk,
				      const struct ist old, const struct ist new)
{
	enum htx_blk_type type;
	struct ist n, v;
	int32_t delta;
	int ret;

	type = htx_get_blk_type(blk);
	n  = htx_get_blk_name(htx, blk);
	v  = htx_get_blk_value(htx, blk);
	delta = new.len - old.len;

	if (unlikely((int32_t)htx_get_blksz(blk) + delta == 0))
		return NULL;

	/* The value length of a header or a trailer is encoded on 20 bits. It
	 * must not overflow on the other fields of the block descriptor.
	 */
	if (unlikely((type == HTX_BLK_HDR || type == HTX_BLK_TLR) &&
		     v.len + delta > HTX_HDR_VALUE_MAX_LEN))
		return NULL;

	if (unlikely(type < HTX_BLK_EOH && htx_hdrs_too_big(htx, delta)))
		return NULL;

	ret = htx_prepare_blk_expansion(htx, blk, delta);
	if (!ret)
		return NULL; /* not enough space */

	if (ret == 1) { /* Replace in place */
		if (delta <= 0) {
			/* compression: copy new data first then move the end */
			htx_memcpy(old.ptr, new.ptr, new.len);
			memmove(old.ptr + new.len, istend(old),
				istend(v) - istend(old));
		}
		else {
			/* expansion: move the end first then copy new data */
			memmove(old.ptr + new.len, istend(old),
				istend(v) - istend(old));
			htx_memcpy(old.ptr, new.ptr, new.len);
		}

		/* set the new block size and update HTX message */
		htx_set_blk_value_len(blk, v.len + delta);
		htx->data += delta;
	}
	else if (ret == 2) { /* New address but no defrag */
		void *ptr = htx_get_blk_ptr(htx, blk);

		/* Copy the name, if any */
		htx_memcpy(ptr, n.ptr, n.len);
		ptr += n.len;

		/* Copy value before old part, if any */
		htx_memcpy(ptr, v.ptr, old.ptr - v.ptr);
		ptr += old.ptr - v.ptr;

		/* Copy new value */
		htx_memcpy(ptr, new.ptr, new.len);
		ptr += new.len;

		/* Copy value after old part, if any */
		htx_memcpy(ptr, istend(old), istend(v) - istend(old));

		/* set the new block size and update HTX message */
		htx_set_blk_value_len(blk, v.len + delta);
		htx->data += delta;
		htx->flags |= HTX_FL_FRAGMENTED;
	}
	else { /* Do a defrag first (it is always an expansion) */
		struct htx_blk tmpblk;
		struct buffer *chunk = alloc_trash_chunk_sz(n.len + v.len + delta);
		void *ptr;

		if (!chunk)
			return NULL;

		ptr = b_orig(chunk);
		b_set_data(chunk, n.len + v.len + delta);

		/* Copy the name, if any */
		htx_memcpy(ptr, n.ptr, n.len);
		ptr += n.len;

		/* Copy value before old part, if any */
		htx_memcpy(ptr, v.ptr, old.ptr - v.ptr);
		ptr += old.ptr - v.ptr;

		/* Copy new value */
		htx_memcpy(ptr, new.ptr, new.len);
		ptr += new.len;

		/* Copy value after old part, if any */
		htx_memcpy(ptr, istend(old), istend(v) - istend(old));

		/* use tmpblk to set new block size before defrag and to compute
		 * the offset after defrag
		 */
		tmpblk.addr = blk->addr;
		tmpblk.info = blk->info;
		htx_set_blk_value_len(&tmpblk, v.len + delta);

		/* htx_defrag() will take care to update the block size and the htx message */
		blk = htx_defrag(htx, blk, tmpblk.info);

		/* finally copy data */
		htx_memcpy(htx_get_blk_ptr(htx, blk), b_orig(chunk), b_data(chunk));
		free_trash_chunk(chunk);
	}

	if (type < HTX_BLK_EOH)
		htx->hdrs_data += delta;

	return blk;
}

/* Transfer HTX blocks from <src> to <dst>, stopping if <count> bytes were
 * transferred (including payload and meta-data). It returns the number of bytes
 * copied. By default, copied blocks are removed from <src> and only full
 * headers and trailers part can be moved. <flags> can be set to change the
 * default behavior:
 *  - HTX_XFER_KEEP_SRC_BLKS: source blocks are not removed
 *  - HTX_XFER_PARTIAL_HDRS_COPY: partial headers and trailers part can be xferred
 *  - HTX_XFER_HDRS_ONLY: Only the headers part is xferred
 *  - HTX_XFER_NO_METADATA: <count> don't include meta-data, only payload
 *  - HTX_XFER_KEEP_FIRST: the block in <dst> copied from the first block of
 *                         <src> (htx->first) becomes the first block of <dst>.
 *                         It is only supported if <dst> is empty, otherwise
 *                         it is ignored. If the copy is rolled back, the
 *                         first block of <dst> is reset when the block is
 *                         removed, and the next added block will be the
 *                         first one.
 */
size_t htx_xfer(struct htx *dst, struct htx *src, size_t count, unsigned int flags)
{
	struct htx_blk *blk, *last_dstblk;
	size_t ret = 0;
	size_t meta_sz = (flags & HTX_XFER_NO_METADATA) ? 0 : sizeof(*blk);
	uint32_t max, last_dstblk_sz;
	uint32_t nb_hdrs = 0;
	int dst_full = 0;
	int keep_first = ((flags & HTX_XFER_KEEP_FIRST) && htx_is_empty(dst));

	/* Note: no test on the end of the message here. Blocks are added one by
	 * one below, using the safe functions. So invalid additions in a message
	 * already ended are detected there.
	 */
	last_dstblk = NULL;
	last_dstblk_sz = 0;
	for (blk = htx_get_head_blk(src); blk && count > meta_sz; blk = htx_get_next_blk(src, blk)) {
		struct ist v;
		enum htx_blk_type type;
		uint32_t sz;

		/* Ignore unused block */
		type = htx_get_blk_type(blk);

		if ((flags & HTX_XFER_HDRS_ONLY) &&
		    type != HTX_BLK_REQ_SL && type != HTX_BLK_RES_SL &&
		    type != HTX_BLK_HDR && type != HTX_BLK_EOH)
			break;

		max = htx_free_data_space(dst);
		if (max  > count - meta_sz)
			max = count - meta_sz;

		if (!max)
			break;

		sz = htx_get_blksz(blk);
		switch (type) {
		case HTX_BLK_DATA:
		case HTX_BLK_RAW_DATA:
			v = htx_get_blk_value(src, blk);
			v = isttrim(v, max);
			v.len = htx_add_data_type(dst, v, type);
			if (!v.len) {
				dst_full = 1;
				goto stop;
			}
			last_dstblk = htx_get_tail_blk(dst);
			last_dstblk_sz = v.len;
			count -= meta_sz + v.len;
			ret += meta_sz + v.len;
			nb_hdrs = 0;
			if (v.len != sz) {
				dst_full = 1;
				goto stop;
			}
			last_dstblk->flags = blk->flags;
			break;

		default:
			if (sz > max) {
				dst_full = 1;
				goto stop;
			}

			last_dstblk = htx_add_blk(dst, type, sz);
			if (!last_dstblk) {
				dst_full = 1;
				goto stop;
			}
			last_dstblk->flags = blk->flags;
			last_dstblk->info = blk->info;
			htx_memcpy(htx_get_blk_ptr(dst, last_dstblk), htx_get_blk_ptr(src, blk), sz);
			last_dstblk_sz = sz;
			count -= meta_sz + sz;
			ret += meta_sz + sz;

			/* Count the start-line, header and trailer blocks
			 * copied at the end of <dst> by this call. Only these
			 * ones may be removed if the copy is interrupted.
			 */
			if (type == HTX_BLK_REQ_SL || type == HTX_BLK_RES_SL || type == HTX_BLK_HDR || type == HTX_BLK_TLR)
				nb_hdrs++;
			else
				nb_hdrs = 0;
			break;
		}

		/* The block was fully copied and is the tail block in <dst> */
		if (keep_first && htx_get_blk_pos(src, blk) == src->first)
			dst->first = htx_get_tail(dst);

		last_dstblk = NULL; /* Reset last_dstblk because it was fully copied */
		last_dstblk_sz = 0;
	}
  stop:
	/* Here, if not NULL, <blk> point on the first not fully copied block in
	 * <src>. And <last_dstblk>, if defined, is the last not fully copied
	 * block in <dst>. So have:
	 *   - <blk> == NULL: everything was copied. <last_dstblk> must be NULL
	 *   - <blk> != NULL && <last_dstblk> == NULL: partial copy but the last block was fully copied
	 *   - <blk> != NULL && <last_dstblk> != NULL: partial copy and the last block was partially copied (DATA block only)
	 */
	if (!(flags & HTX_XFER_PARTIAL_HDRS_COPY)) {
		/* Partial headers/trailers copy is not supported */
		struct htx_blk *dstblk;
		enum htx_blk_type type = HTX_BLK_UNUSED;

		dstblk = htx_get_tail_blk(dst);
		if (dstblk)
			type = htx_get_blk_type(dstblk);

		/* the last copied block is a start-line, a header or a
		 * trailer. Blocks already present in <dst> before this call
		 * must not be considered.
		 */
		if (nb_hdrs && (type == HTX_BLK_REQ_SL || type == HTX_BLK_RES_SL || type == HTX_BLK_HDR || type == HTX_BLK_TLR)) {
			/* <src> cannot have partial headers or trailers part */
			BUG_ON(blk == NULL);

			/* Remove partial headers/trailers copied by this call
			 * from <dst> and rollback on <src> to not remove them
			 * later
			 */
			while (nb_hdrs && (type == HTX_BLK_REQ_SL || type == HTX_BLK_RES_SL || type == HTX_BLK_HDR || type == HTX_BLK_TLR)) {
				ret -= meta_sz + htx_get_blksz(dstblk);
				htx_remove_blk(dst, dstblk);
				nb_hdrs--;
				dstblk = htx_get_tail_blk(dst);
				blk = htx_get_prev_blk(src, blk);
				if (!dstblk)
					break;
				type = htx_get_blk_type(dstblk);
			}

			/* Report if the xfer was interrupted because <dst> was
			 * full but is was originally empty
			 */
			if (dst_full && htx_is_empty(dst))
				src->flags |= HTX_FL_PARSING_ERROR;
		}
	}

	if (!(flags & HTX_XFER_KEEP_SRC_BLKS)) {
		/* True xfer performed, remove copied block from <src> */
		struct htx_blk *blk2;

		/* Remove all fully copied blocks */
		if (!blk)
			htx_drain(src, src->data);
		else {
			for (blk2 = htx_get_head_blk(src); blk2 && blk2 != blk; blk2 = htx_remove_blk(src, blk2));

			/* If copy was stopped on a DATA block and the last destination
			 * block is not NULL, it means a partial copy was performed. So
			 * cut the source block accordingly
			 */
			if (last_dstblk && blk2 && htx_is_data_type(htx_get_blk_type(blk2))) {
				htx_cut_data_blk(src, blk2, last_dstblk_sz);
			}
		}
	}

	/* Everything was copied, transfer HTX error flags too */
	if (!blk) {
		dst->flags |= (src->flags & (HTX_FL_PARSING_ERROR|HTX_FL_PROCESSING_ERROR));
		if (!(flags & HTX_XFER_KEEP_SRC_BLKS))
			src->flags = 0;
	}

	return ret;
}

/* Replaces an header by a new one. The new header can be smaller or larger than
 * the old one. It returns the new block on success, otherwise it returns NULL.
 * The header name is always lower cased. NULL is returned if the replacement
 * would create an empty block (empty name and empty value).
 */
struct htx_blk *htx_replace_header(struct htx *htx, struct htx_blk *blk,
				   const struct ist name, const struct ist value)
{
	enum htx_blk_type type;
	void *ptr;
	int32_t delta;
	int ret;

	type = htx_get_blk_type(blk);
	if (type != HTX_BLK_HDR)
		return NULL;

	if (name.len > HTX_HDR_NAME_MAX_LEN || value.len > HTX_HDR_VALUE_MAX_LEN)
		return NULL;

	if (!name.len && !value.len)
		return NULL;

	delta = name.len + value.len - htx_get_blksz(blk);
	if (unlikely(htx_hdrs_too_big(htx, delta)))
		return NULL;

	ret = htx_prepare_blk_expansion(htx, blk, delta);
	if (!ret)
		return NULL; /* not enough space */


	/* Replace in place or at a new address is the same. We replace all the
	 * header (name+value). Only take care to defrag the message if
	 * necessary. */
	if (ret == 3)
		blk = htx_defrag(htx, blk, (type << 28) + (value.len << 8) + name.len);
	else {
		if (ret == 2)
			htx->flags |= HTX_FL_FRAGMENTED;
		/* Set the new block size and update HTX message */
		blk->info = (type << 28) + (value.len << 8) + name.len;
		htx->data += delta;
	}

	htx->hdrs_data += delta;

	/* Finally, copy data. */
	ptr = htx_get_blk_ptr(htx, blk);
	ist2bin_lc(ptr, name);
	htx_memcpy(ptr + name.len, value.ptr, value.len);
	return blk;
}

/* Replaces the parts of the start-line. It returns the new start-line on
 * success, otherwise it returns NULL. It is the caller responsibility to update
 * sl->info, if necessary.
 */
struct htx_sl *htx_replace_stline(struct htx *htx, struct htx_blk *blk, const struct ist p1,
				  const struct ist p2, const struct ist p3)
{
	enum htx_blk_type type;
	struct htx_sl *sl;
	struct htx_sl tmp; /* used to save sl->info and sl->flags */
	uint32_t sz;
	int32_t delta;
	int ret;

	type = htx_get_blk_type(blk);
	if (type != HTX_BLK_REQ_SL && type != HTX_BLK_RES_SL)
		return NULL;

	/* Save start-line info and flags */
	sl = htx_get_blk_ptr(htx, blk);
	tmp.info = sl->info;
	tmp.flags = sl->flags;

	sz = htx_get_blksz(blk);
	delta = sizeof(*sl) + p1.len + p2.len + p3.len - sz;

	if (unlikely(htx_hdrs_too_big(htx, delta)))
		return NULL;

	ret = htx_prepare_blk_expansion(htx, blk, delta);
	if (!ret)
		return NULL; /* not enough space */

	/* Replace in place or at a new address is the same. We replace all the
	 * start-line. Only take care to defrag the message if necessary. */
	if (ret == 3)  {
		blk = htx_defrag(htx, blk, (type << 28) + sz + delta);
	}
	else {
		if (ret == 2)
			htx->flags |= HTX_FL_FRAGMENTED;
		/* Set the new block size and update HTX message */
		blk->info = (type << 28) + sz + delta;
		htx->data += delta;
	}

	htx->hdrs_data += delta;

	/* Restore start-line info and flags and copy parts of the start-line */
	sl = htx_get_blk_ptr(htx, blk);
	sl->info = tmp.info;
	sl->flags = tmp.flags;

	HTX_SL_P1_LEN(sl) = p1.len;
	HTX_SL_P2_LEN(sl) = p2.len;
	HTX_SL_P3_LEN(sl) = p3.len;

	htx_memcpy(HTX_SL_P1_PTR(sl), p1.ptr, p1.len);
	htx_memcpy(HTX_SL_P2_PTR(sl), p2.ptr, p2.len);
	htx_memcpy(HTX_SL_P3_PTR(sl), p3.ptr, p3.len);

	return sl;
}

/* Reserves the maximum possible size for an HTX data block, by extending an
 * existing one or by creating a now one. It returns a compound result with the
 * HTX block and the position where new data must be inserted (0 for a new
 * block). If an error occurs or if there is no space left, NULL is returned
 * instead of a pointer on an HTX block.
 */
struct htx_ret htx_reserve_max_data(struct htx *htx)
{
	struct htx_blk *blk, *tailblk;
	uint32_t sz, room;
	int32_t len = htx_free_data_space(htx);
	uint32_t flags = 0;

	BUG_ON(htx_msg_ended(htx));

	if (!len)
		return (struct htx_ret){.ret = 0, .blk = NULL};

	if (htx->head == -1)
		goto rsv_new_block;

	/* get the tail and head block */
	tailblk = htx_get_tail_blk(htx);
	if (tailblk == NULL)
		goto rsv_new_block;

	/* Don't try to append data if the last inserted block is not of the
	 * same type or if it is the end of the message */
	if (tailblk->flags & HTX_BLK_FL_EOM)
		goto rsv_new_block;
	if (htx_get_blk_type(tailblk) != HTX_BLK_DATA) {
		/* A NOOP block may be found anywhere, so it does not make the
		 * message unordered.
		 */
		if (htx_get_blk_type(tailblk) > HTX_BLK_DATA && htx_get_blk_type(tailblk) != HTX_BLK_NOOP)
			flags |= HTX_FL_UNORDERED;
		goto rsv_new_block;
	}

	if (htx->flags & HTX_FL_FRAGMENTED) {
		htx_defrag(htx, NULL, 0);
		tailblk = htx_get_tail_blk(htx);
		if (tailblk == NULL)
			goto rsv_new_block;
	}
	sz = htx_get_blksz(tailblk);

	/*
	 * Same type and enough space: append data
	 */
	if (!htx->head_addr) {
		if (tailblk->addr+sz != htx->tail_addr)
			goto rsv_new_block;
		room = (htx_pos_to_addr(htx, htx->tail) - htx->tail_addr);
	}
	else {
		if (tailblk->addr+sz != htx->head_addr)
			goto rsv_new_block;
		room = (htx->end_addr - htx->head_addr);
	}
	BUG_ON((int32_t)room < 0);
	if (room < len)
		len = room;

	htx_change_blk_value_len(htx, tailblk, sz+len);

	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);
	return (struct htx_ret){.ret = sz, .blk = tailblk};

rsv_new_block:
	blk = htx_add_blk(htx, HTX_BLK_DATA, len);
	if (!blk)
		return (struct htx_ret){.ret = 0, .blk = NULL};
	htx->flags |= flags;
	blk->info += len;
	return (struct htx_ret){.ret = 0, .blk = blk};
}

/* Adds an HTX block of type DATA in <htx>. It first tries to append data if
 * possible. It returns the number of bytes consumed from <data>, which may be
 * zero if nothing could be copied.
 */
size_t htx_add_data_type(struct htx *htx, const struct ist data, enum htx_blk_type type)
{
	struct htx_blk *blk, *tailblk;
	void *ptr;
	uint32_t sz, room;
	int32_t len = data.len;
	uint32_t flags = 0;

	BUG_ON(!htx_is_data_type(type));

	/* Only tunneled data may be added in a message already ended */
	BUG_ON(htx_msg_ended(htx) && type != HTX_BLK_RAW_DATA);

	/* Not enough space to store data */
	if (len > htx_free_data_space(htx))
		len = htx_free_data_space(htx);

	if (!len)
		return 0;

	if (htx->head == -1)
		goto add_new_block;

	/* get the tail and head block */
	tailblk = htx_get_tail_blk(htx);
	if (tailblk == NULL)
		goto add_new_block;

	/* Don't try to append data if the last inserted block is not of the
	 * same type or if it is the end of the message */
	if (tailblk->flags & HTX_BLK_FL_EOM)
		goto add_new_block;
	if (htx_get_blk_type(tailblk) != type) {
		/* A NOOP block may be found anywhere, so it does not make the
		 * message unordered.
		 */
		if (htx_get_blk_type(tailblk) > type && htx_get_blk_type(tailblk) != HTX_BLK_NOOP)
			flags |= HTX_FL_UNORDERED;
		goto add_new_block;
	}

	if (htx->flags & HTX_FL_FRAGMENTED) {
		htx_defrag(htx, NULL, 0);
		tailblk = htx_get_tail_blk(htx);
		if (tailblk == NULL)
			goto add_new_block;
	}
	sz = htx_get_blksz(tailblk);
	if (sz + data.len >= (256 << 20))
		goto add_new_block;
	/*
	 * Same type and enough space: append data
	 */
	if (!htx->head_addr) {
		if (tailblk->addr+sz != htx->tail_addr)
			goto add_new_block;
		room = (htx_pos_to_addr(htx, htx->tail) - htx->tail_addr);
	}
	else {
		if (tailblk->addr+sz != htx->head_addr)
			goto add_new_block;
		room = (htx->end_addr - htx->head_addr);
	}
	BUG_ON((int32_t)room < 0);
	if (room < len)
		len = room;

  append_data:
	/* Append data and update the block itself */
	ptr = htx_get_blk_ptr(htx, tailblk);
	htx_memcpy(ptr + sz, data.ptr, len);
	htx_change_blk_value_len(htx, tailblk, sz+len);

	BUG_ON((int32_t)htx->tail_addr < 0);
	BUG_ON((int32_t)htx->head_addr < 0);
	BUG_ON(htx->end_addr > htx->tail_addr);
	BUG_ON(htx->head_addr > htx->end_addr);
	return len;

  add_new_block:
	blk = htx_add_blk(htx, type, len);
	if (!blk)
		return 0;

	htx->flags |= flags;
	blk->info += len;
	htx_memcpy(htx_get_blk_ptr(htx, blk), data.ptr, len);
	return len;
}

/* Adds an HTTP DATA block in <htx>. See htx_add_data_type() for details. */
size_t htx_add_data(struct htx *htx, const struct ist data)
{
	return htx_add_data_type(htx, data, HTX_BLK_DATA);
}

/* Adds a RAW DATA block in <htx>, to store tunneled data. Unlike HTTP data,
 * these ones may be added in a message already ended. See htx_add_data_type()
 * for details.
 */
size_t htx_add_raw_data(struct htx *htx, const struct ist data)
{
	return htx_add_data_type(htx, data, HTX_BLK_RAW_DATA);
}


/* Adds an HTX block of type DATA in <htx> just after all other DATA
 * blocks. Because it relies on htx_add_data_atonce(), It may be happened to a
 * DATA block if possible. But, if the function succeeds, it will be the last
 * DATA block in all cases. If an error occurred, NULL is returned. Otherwise,
 * on success, the updated block (or the new one) is returned.
 */
struct htx_blk *htx_add_last_data(struct htx *htx, struct ist data)
{
	struct htx_blk *blk, *pblk;
	int eom = htx_msg_ended(htx);

	/* Data may be added in a message already ended. In this case, the block
	 * is first appended, after the block carrying the EOM flag, and then
	 * moved after the last DATA block. So the unsafe version is used here and
	 * the EOM flag is transferred below.
	 */
	blk = __htx_add_data_type_atonce(htx, data, HTX_BLK_DATA);
	if (!blk)
		return NULL;

	for (pblk = htx_get_prev_blk(htx, blk); pblk; pblk = htx_get_prev_blk(htx, pblk)) {
		if (htx_get_blk_type(pblk) <= HTX_BLK_DATA) {
			blk->flags |= (pblk->flags & HTX_BLK_FL_EOM);
			pblk->flags &= ~HTX_BLK_FL_EOM;
			break;
		}

		/* Swap .addr and .info fields */
		blk->flags ^= pblk->flags; pblk->flags ^= blk->flags; blk->flags ^= pblk->flags;
		blk->addr ^= pblk->addr; pblk->addr ^= blk->addr; blk->addr ^= pblk->addr;
		blk->info ^= pblk->info; pblk->info ^= blk->info; blk->info ^= pblk->info;

		if (blk->addr == pblk->addr)
			blk->addr += htx_get_blksz(pblk);
		blk = pblk;
	}

	/* The EOM flag was transferred on the new DATA block, or moved with the
	 * blocks placed after it. So a message already ended must still be ended.
	 */
	BUG_ON_HOT(eom && !htx_msg_ended(htx));
	return blk;
}

/* Append the HTX message <src> to the HTX message <dst>. It returns 1 on
 * success and 0 on error.  All the message or nothing is copied. If an error
 * occurred, all blocks from <src> already appended to <dst> are truncated. On
 * success, the EOM flag is set on <dst> if also set on <src>.
 *
 * It is the caller responsibility to take care the result remains valid.
 */
int htx_append_msg(struct htx *dst, const struct htx *src)
{
	struct htx_blk *blk, *newblk;
	enum htx_blk_type type;
	uint32_t blksz, offset = dst->data;

	BUG_ON(htx_msg_ended(dst));

	for (blk = htx_get_head_blk(src); blk; blk = htx_get_next_blk(src, blk)) {
		type = htx_get_blk_type(blk);
		blksz = htx_get_blksz(blk);
		newblk = htx_add_blk(dst, type, blksz);
		if (!newblk)
			goto error;
		newblk->flags = blk->flags;
		newblk->info = blk->info;
		htx_memcpy(htx_get_blk_ptr(dst, newblk), htx_get_blk_ptr(src, blk), blksz);
	}
	return 1;

  error:
	htx_truncate(dst, offset);
	return 0;
}


/* If possible, transfer HTX blocks from <src> to a small buffer. This function
 * allocate the small buffer and makes <dst> point on it. If <dst> is not empty
 * or if <src> contains to many data, NULL is returned. If the allocation
 * failed, NULL is returned. Otherwise <dst> is returned.  <flags> instructs how
 * the transfer must be performed.
 */
struct buffer *__htx_xfer_to_small_buffer(struct buffer *dst, struct buffer *src, unsigned int flags)
{
	struct htx *dst_htx;
	struct htx *src_htx = htxbuf(src);
	size_t sz = (sizeof(struct htx) + htx_used_space(src_htx));

	if (dst->size || sz > global.tune.bufsize_small  || !b_alloc_small(dst))
		return NULL;
	dst_htx = htx_from_buf(dst);
	htx_xfer(dst_htx, src_htx, src_htx->size, flags);
	htx_to_buf(dst_htx, dst);
	return dst;
}

/* If possible, transfer HTX blocks from <src> to a large buffer. This function
 * allocates the large buffer and makes <dst> point on it. If <dst> is not empty
 * or if <src> contains to many data, NULL is returned. If the allocation
 * failed, NULL is returned. Otherwise <dst> is returned.  <flags> instructs how
 * the transfer must be performed.
 */
struct buffer *__htx_xfer_to_large_buffer(struct buffer *dst, struct buffer *src, unsigned int flags)
{
	struct htx *dst_htx;
	struct htx *src_htx = htxbuf(src);
	size_t sz = (sizeof(struct htx) + htx_used_space(src_htx));

	if (dst->size || sz > global.tune.bufsize_large || !b_alloc_large(dst))
		return NULL;
	dst_htx = htx_from_buf(dst);
	htx_xfer(dst_htx, src_htx, src_htx->size, flags);
	htx_to_buf(dst_htx, dst);
	return dst;
}

/* Move HTX blocks from <src> to <dst>. Relies on __htx_xfer_to_small_buffer() */
struct buffer *htx_move_to_small_buffer(struct buffer *dst, struct buffer *src)
{
	return __htx_xfer_to_small_buffer(dst, src, HTX_XFER_KEEP_FIRST);
}

/* Move HTX blocks from <src> to <dst>. Relies on __htx_xfer_to_large_buffer() */
struct buffer *htx_move_to_large_buffer(struct buffer *dst, struct buffer *src)
{
	return __htx_xfer_to_large_buffer(dst, src, HTX_XFER_KEEP_FIRST);
}

/* Copy HTX blocks from <src> to <dst>. Relies on __htx_xfer_to_small_buffer() */
struct buffer *htx_copy_to_small_buffer(struct buffer *dst, struct buffer *src)
{
	return __htx_xfer_to_small_buffer(dst, src, HTX_XFER_KEEP_SRC_BLKS|HTX_XFER_KEEP_FIRST);
}

/* Copy HTX blocks from <src> to <dst>. Relies on __htx_xfer_to_large_buffer() */
struct buffer *htx_copy_to_large_buffer(struct buffer *dst, struct buffer *src)
{
	return __htx_xfer_to_large_buffer(dst, src, HTX_XFER_KEEP_SRC_BLKS|HTX_XFER_KEEP_FIRST);
}
