#include "fd_repair.h"
#include "../../ballet/bmtree/fd_bmtree.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../flamenco/alpenglow/fd_block_marker_serde.h"

static fd_mr32_t const mr32_zero = { { 0 } };

static inline int
mr32_is_zero( fd_mr32_t const * a ) {
  return !memcmp( a->uc, mr32_zero.uc, sizeof(fd_mr32_t) );
}

static inline int
mr32_eq( fd_mr32_t const * a,
         fd_mr32_t const * b ) {
  return !memcmp( a->uc, b->uc, sizeof(fd_mr32_t) );
}

static inline int
mr20_eq( fd_mr20_t const * a,
         fd_mr20_t const * b ) {
  return !memcmp( a->uc, b->uc, sizeof(fd_mr20_t) );
}

static inline fd_mr32_t
mr32_from_hash( fd_hash_t const * h ) {
  fd_mr32_t out;
  memcpy( out.uc, h->uc, sizeof(fd_mr32_t) );
  return out;
}

static inline fd_hash_t
hash_from_mr32( fd_mr32_t const * m ) {
  fd_hash_t out;
  memcpy( out.uc, m->uc, sizeof(fd_hash_t) );
  return out;
}

static inline uint
next_gen( uint gen ) {
  gen++;
  return gen ? gen : 1U;
}

static inline uint
blk_idx_null( fd_repair_t const * self ) {
  return (uint)fd_repair_blk_pool_idx_null( self->blk_pool );
}

static inline uint
fec_idx_null( fd_repair_t const * self ) {
  return (uint)fd_repair_fec_pool_idx_null( self->fec_pool );
}

static inline uint
marker_idx_null( fd_repair_t const * self ) {
  return (uint)fd_repair_marker_pool_idx_null( self->marker_pool );
}

/* Strict overflow-safe [root+1, root+slot_max) window predicate. */

static inline int
slot_in_window( fd_repair_t const * self,
                ulong               slot ) {
  if( FD_UNLIKELY( self->root == ULONG_MAX ) ) return 0;
  if( FD_UNLIKELY( slot <= self->root ) ) return 0;
  return (slot - self->root) < self->slot_max;
}

static inline int
zero_parent_dmr_allowed( ulong slot ) {
  return slot == 0UL;
}

static inline int
parents_match( fd_repair_t const * self,
               ulong               slot_a,
               fd_mr32_t const *   dmr_a,
               ulong               slot_b,
               fd_mr32_t const *   dmr_b ) {
  if( slot_a != slot_b ) return 0;
  if( mr32_eq( dmr_a, dmr_b ) ) return 1;
  if( !self->snap_has_block_id && slot_a == self->snap_slot && self->root == self->snap_slot ) return 1;
  return 0;
}

static fd_repair_slot_meta_t *
slot_meta_upsert( fd_repair_t * self,
                  ulong         slot ) {
  fd_repair_slot_meta_t * meta = &self->slot_meta[ slot % self->slot_max ];
  if( FD_UNLIKELY( meta->slot != slot ) ) {
    uint null_idx       = blk_idx_null( self );
    meta->slot          = slot;
    meta->eager_blk_idx = null_idx;
    meta->final_blk_idx = null_idx;
    meta->invalidated   = 0;
    meta->skipped       = 0;
    meta->leader        = 0;
  }
  return meta;
}

fd_repair_slot_meta_t const *
fd_repair_slot_meta_query( fd_repair_t const * self,
                           ulong               slot ) {
  if( FD_UNLIKELY( !self || !self->slot_max || slot == ULONG_MAX ) ) return NULL;
  fd_repair_slot_meta_t const * meta = &self->slot_meta[ slot % self->slot_max ];
  return meta->slot == slot ? meta : NULL;
}

/* Exact DMR lookup within a slot, optionally excluding one block. */

static fd_repair_blk_t *
blk_query_dmr( fd_repair_t *           self,
               ulong                   slot,
               fd_mr32_t const *       dmr,
               fd_repair_blk_t const * excl ) {
  for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
       blk;
       blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
    if( blk != excl && blk->has_dmr && mr32_eq( &blk->dmr, dmr ) ) return blk;
  }
  return NULL;
}

fd_repair_blk_t *
fd_repair_blk_query( fd_repair_t *     self,
                     ulong             slot,
                     fd_mr32_t const * blk_mr ) {
  if( FD_UNLIKELY( !self || !blk_mr ) ) return NULL;
  if( mr32_is_zero( blk_mr ) && slot != 0UL ) {
    fd_repair_blk_t * eager = fd_repair_blk_query_eager( self, slot );
    if( eager ) return eager;
  }
  return blk_query_dmr( self, slot, blk_mr, NULL );
}

fd_repair_blk_t *
fd_repair_blk_query_eager( fd_repair_t * self,
                           ulong         slot ) {
  fd_repair_slot_meta_t const * meta = fd_repair_slot_meta_query( self, slot );
  if( !meta ) return NULL;
  if( meta->eager_blk_idx == blk_idx_null( self ) ) return NULL;
  return fd_repair_blk_pool_ele( self->blk_pool, meta->eager_blk_idx );
}

fd_repair_fec_t *
fd_repair_fec_query( fd_repair_t *   self,
                     ulong           slot,
                     uint            fec_set_idx,
                     fd_mr_t const * fec_mr ) {
  if( FD_UNLIKELY( !self || !fec_mr ) ) return NULL;
  if( FD_UNLIKELY( (fec_set_idx % FD_FEC_SHRED_CNT) != 0U ) ) return NULL;
  uint k = fec_set_idx / FD_FEC_SHRED_CNT;
  if( FD_UNLIKELY( (ulong)k >= self->fec_blk_max ) ) return NULL;
  fd_repair_fec_t * fec = fd_repair_fec_map_ele_query( self->fec_map, fec_mr, NULL, self->fec_pool );
  if( !fec || fec->slot != slot || fec->fec_idx != k ) return NULL;
  return fec;
}

/* FEC and marker pool lifecycle helpers. */

static inline fd_block_header_t const *
fec_block_header( fd_repair_t const *     self,
                  fd_repair_fec_t const * fec ) {
  if( !fec->is_block_header || fec->marker_idx == marker_idx_null( self ) ) return NULL;
  return &fd_repair_marker_pool_ele_const( self->marker_pool, fec->marker_idx )->block_header;
}

static inline fd_update_parent_t const *
fec_update_parent( fd_repair_t const *     self,
                   fd_repair_fec_t const * fec ) {
  if( !fec->is_update_parent || fec->marker_idx == marker_idx_null( self ) ) return NULL;
  return &fd_repair_marker_pool_ele_const( self->marker_pool, fec->marker_idx )->update_parent;
}

static fd_repair_marker_t *
fec_marker_acquire( fd_repair_t *     self,
                    fd_repair_fec_t * fec ) {
  uint null_marker = marker_idx_null( self );
  if( fec->marker_idx == null_marker ) {
    if( FD_UNLIKELY( !fd_repair_marker_pool_free( self->marker_pool ) ) ) return NULL;
    fec->marker_idx = (uint)fd_repair_marker_pool_idx_acquire( self->marker_pool );
  }
  return fd_repair_marker_pool_ele( self->marker_pool, fec->marker_idx );
}

static int
fec_set_block_header( fd_repair_t *             self,
                      fd_repair_fec_t *         fec,
                      fd_block_header_t const * hdr ) {
  fd_repair_marker_t * m = fec_marker_acquire( self, fec );
  if( FD_UNLIKELY( !m ) ) return 0;
  m->block_header       = *hdr;
  fec->is_block_header  = 1;
  fec->is_update_parent = 0;
  return 1;
}

static int
fec_set_update_parent( fd_repair_t *              self,
                       fd_repair_fec_t *          fec,
                       fd_update_parent_t const * upd,
                       int                        allow_reserve ) {
  if( FD_UNLIKELY( !fd_is_start_of_window( fec->slot ) ) ) {
    /* Non-window-start UpdateParent is always invalid; record the flag
       without allocating from marker_pool. */
    fec->is_update_parent = 1;
    fec->is_block_header  = 0;
    return 1;
  }
  if( !allow_reserve && fec->marker_idx == marker_idx_null( self ) &&
      FD_UNLIKELY( fd_repair_marker_pool_free( self->marker_pool ) <= self->blk_max ) ) {
    return 0;
  }
  fd_repair_marker_t * m = fec_marker_acquire( self, fec );
  if( FD_UNLIKELY( !m ) ) return 0;
  m->update_parent      = *upd;
  fec->is_update_parent = 1;
  fec->is_block_header  = 0;
  return 1;
}

static fd_repair_fec_t *
fec_acquire( fd_repair_t *   self,
             ulong           slot,
             uint            fec_idx,
             fd_mr_t const * key,
             long            first_ts ) {
  if( FD_UNLIKELY( !fd_repair_fec_pool_free( self->fec_pool ) ) ) return NULL;
  fd_repair_fec_t * fec = fd_repair_fec_pool_ele_acquire( self->fec_pool );
  memset( fec, 0, sizeof(fd_repair_fec_t) );
  fec->mr         = *key;
  fec->slot       = slot;
  fec->fec_idx    = fec_idx;
  fec->marker_idx = marker_idx_null( self );
  fec->first_ts   = first_ts;
  fd_repair_fec_map_ele_insert( self->fec_map, fec, self->fec_pool );
  return fec;
}

static void
fec_release( fd_repair_t *     self,
             fd_repair_fec_t * fec ) {
  uint null_marker = marker_idx_null( self );
  if( fec->marker_idx != null_marker ) {
    fd_repair_marker_pool_idx_release( self->marker_pool, fec->marker_idx );
    fec->marker_idx = null_marker;
  }
  fd_repair_fec_map_ele_remove_fast( self->fec_map, fec, self->fec_pool );
  fd_repair_fec_pool_ele_release( self->fec_pool, fec );
}

static void
blk_detach_fec( fd_repair_t *     self,
                fd_repair_blk_t * blk,
                uint              k ) {
  uint null_fec = fec_idx_null( self );
  uint fidx     = blk->fecs[ k ];
  if( fidx == null_fec ) return;
  blk->fecs[ k ] = null_fec;

  int held = 0;
  for( fd_repair_blk_t const * other = fd_repair_blk_map_ele_query_const( self->blk_map, &blk->slot, NULL, self->blk_pool );
       other && !held;
       other = fd_repair_blk_map_ele_next_const( other, NULL, self->blk_pool ) ) {
    held = (other != blk && other->fecs[ k ] == fidx);
  }
  if( held ) return;

  fec_release( self, fd_repair_fec_pool_ele( self->fec_pool, fidx ) );
}

static void
blk_release_fecs( fd_repair_t *     self,
                  fd_repair_blk_t * blk ) {
  for( ulong k=0UL; k<self->fec_blk_max; k++ ) {
    blk_detach_fec( self, blk, (uint)k );
  }
  blk->completed_fec_cnt = 0U;
}

/* Report snapshot ring, drained via fd_repair_report_pop. */

static void
report_push( fd_repair_t *     self,
             fd_repair_blk_t * blk ) {
  if( blk->telemetry.reported ) return;
  blk->telemetry.reported = 1;

  if( self->report_cnt == FD_REPAIR_REPORT_MAX ) {
    self->report_head = (self->report_head + 1UL) % FD_REPAIR_REPORT_MAX;
    self->report_cnt--;
    self->report_drop_cnt++;
  }

  ulong                idx = (self->report_head + self->report_cnt) % FD_REPAIR_REPORT_MAX;
  fd_repair_report_t * rep = &self->report_q[ idx ];
  self->report_cnt++;

  memset( rep, 0, offsetof( fd_repair_report_t, fecs ) );
  rep->slot         = blk->slot;
  rep->dmr          = blk->has_dmr ? blk->dmr : mr32_zero;
  rep->parent_slot  = blk->parent_slot;
  rep->parent_dmr   = blk->parent_slot != ULONG_MAX ? blk->parent_dmr : mr32_zero;
  rep->cmpl_fec_cnt = blk->cmpl_fec_cnt;
  rep->has_dmr      = blk->has_dmr;
  rep->is_leader    = blk->is_leader;
  rep->is_notarized = blk->is_notarized;
  rep->telemetry    = blk->telemetry;

  uint  null_fec = fec_idx_null( self );
  ulong fec_lim  = blk->cmpl_fec_cnt ? (ulong)blk->cmpl_fec_cnt : (ulong)blk->rcvd_fec_cnt;
  fec_lim = fd_ulong_min( fec_lim, self->fec_blk_max );
  fec_lim = fd_ulong_min( fec_lim, FD_REPAIR_REPORT_FEC_MAX );

  ulong out_cnt = 0UL;
  for( ulong k=0UL; k<fec_lim; k++ ) {
    uint fidx = blk->fecs[ k ];
    if( fidx == null_fec ) continue;
    fd_repair_fec_t const *  src = fd_repair_fec_pool_ele_const( self->fec_pool, fidx );
    fd_repair_report_fec_t * dst = &rep->fecs[ out_cnt++ ];
    dst->mr              = src->fec_complete ? src->mr.mr32 : mr32_zero;
    dst->fec_set_idx     = (uint)(k * FD_FEC_SHRED_CNT);
    dst->data_rcvd       = src->fec_complete ? src->data_rcvd : 0U;
    dst->parity_rcvd     = src->parity_rcvd;
    dst->repair_rcvd     = src->repair_rcvd;
    dst->dup_shred_cnt   = src->dup_shred_cnt;
    dst->final_shred_src = src->final_shred_src;
    dst->fec_complete    = src->fec_complete;
    dst->first_ts        = src->first_ts;
    dst->cmpl_ts         = src->cmpl_ts;
  }
  rep->fec_cnt = out_cnt;
}

int
fd_repair_report_pop( fd_repair_t *        self,
                      fd_repair_report_t * out ) {
  if( FD_UNLIKELY( !self || !out ) ) return 0;
  if( !self->report_cnt ) return 0;
  fd_repair_report_t const * rep     = &self->report_q[ self->report_head ];
  ulong                      fec_cnt = fd_ulong_min( rep->fec_cnt, FD_REPAIR_REPORT_FEC_MAX );
  memcpy( out, rep, offsetof( fd_repair_report_t, fecs ) + fec_cnt * sizeof(fd_repair_report_fec_t) );
  self->report_head = (self->report_head + 1UL) % FD_REPAIR_REPORT_MAX;
  self->report_cnt--;
  return 1;
}

static void
blk_clear_sched_flags( fd_repair_t *     self,
                       fd_repair_blk_t * blk ) {
  blk->meta_req    = 0;
  blk->highest_req = 0;
  blk->orphan_req  = 0;
  memset( blk->root_req_bmap,  0, self->fec_bmap_words * sizeof(ulong) );
  memset( blk->shred_req_bmap, 0, self->fec_bmap_words * sizeof(ulong) );
}

int
fd_repair_blk_needs_repair( fd_repair_t const *     self,
                            fd_repair_blk_t const * blk ) {
  if( FD_UNLIKELY( !self || !blk ) ) return 0;
  if( FD_UNLIKELY( !slot_in_window( self, blk->slot ) ) ) return 0;
  if( FD_UNLIKELY( blk->hard_dead || blk->dead || blk->is_leader ) ) return 0;
  if( FD_UNLIKELY( !blk->is_by_id && !blk->eager && blk->role == FD_REPAIR_ROLE_EAGER ) ) return 0;

  if( blk->cmpl_fec_cnt == 0U || blk->completed_fec_cnt < blk->cmpl_fec_cnt ) return 1;

  uint null_idx    = blk_idx_null( self );
  int  orphan_root = (blk->parent == null_idx) ||
                     (self->blk_pool[ blk->parent ].parent_slot == ULONG_MAX &&
                      &self->blk_pool[ blk->parent ] != self->root_blk);
  if( orphan_root && blk->parent_slot != ULONG_MAX &&
      blk->parent_slot > self->root && !mr32_is_zero( &blk->parent_dmr ) ) {
    return 1;
  }
  return 0;
}

ulong
fd_repair_treap_pending_cnt( fd_repair_t const * self ) {
  if( FD_UNLIKELY( !self ) ) return 0UL;
  ulong cnt = 0UL;
  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    cnt += fd_repair_treap_ele_cnt( self->treaps[ r ] );
  }
  return cnt;
}

int
fd_repair_has_deliverable( fd_repair_t const * self ) {
  if( FD_UNLIKELY( !self ) ) return 0;
  return !fd_repair_deliver_dlist_is_empty( self->deliver_q, self->blk_pool );
}

int
fd_repair_blk_treap_insert( fd_repair_t *     self,
                            fd_repair_blk_t * blk ) {
  if( FD_UNLIKELY( !self || !blk ) ) return 0;
  if( blk->in_treap ) return 0;
  if( !fd_repair_blk_needs_repair( self, blk ) ) return 0;
  fd_repair_treap_ele_insert( self->treaps[ blk->role ], blk, self->blk_pool );
  blk->in_treap = 1;
  return 1;
}

static int
blk_treap_remove( fd_repair_t *     self,
                  fd_repair_blk_t * blk ) {
  if( !blk->in_treap ) return 0;
  fd_repair_treap_ele_remove( self->treaps[ blk->role ], blk, self->blk_pool );
  blk->in_treap = 0;
  return 1;
}

fd_repair_blk_t *
fd_repair_blk_treap_pop( fd_repair_t * self,
                         uint          role ) {
  if( FD_UNLIKELY( !self || role >= FD_REPAIR_ROLE_CNT ) ) return NULL;
  fd_repair_treap_t * treap = self->treaps[ role ];
  if( !fd_repair_treap_ele_cnt( treap ) ) return NULL;
  fd_repair_treap_fwd_iter_t iter = fd_repair_treap_fwd_iter_init( treap, self->blk_pool );
  fd_repair_blk_t *          blk  = fd_repair_treap_fwd_iter_ele( iter, self->blk_pool );
  fd_repair_treap_ele_remove( treap, blk, self->blk_pool );
  blk->in_treap = 0;
  return blk;
}

/* Role promotion preserves blk->eager so promoted non-by-id blocks that
   still need orphan repair are never stranded.  Non-by-id blocks are
   only ever promoted once all FECs are complete and DMR is computed. */

static void
promote_role( fd_repair_t *     self,
              fd_repair_blk_t * blk,
              uchar             new_role ) {
  if( new_role <= blk->role ) return;
  FD_TEST( blk->is_by_id ||
           (blk->has_dmr && blk->cmpl_fec_cnt > 0U && blk->completed_fec_cnt >= blk->cmpl_fec_cnt) );
  blk_treap_remove( self, blk );
  blk->role = new_role;
  blk_clear_sched_flags( self, blk );
  fd_repair_blk_treap_insert( self, blk );
}

static void
orphan_map_insert( fd_repair_t *     self,
                   fd_repair_blk_t * blk ) {
  if( blk->in_orphan_map || blk == self->root_blk ) return;
  if( blk->parent != blk_idx_null( self ) ) return;
  if( blk->parent_slot == ULONG_MAX ) return;
  if( mr32_is_zero( &blk->parent_dmr ) && !zero_parent_dmr_allowed( blk->parent_slot ) ) return;
  if( !blk->is_by_id && !blk->is_leader && !blk->hdr_known && blk->init_fec_cnt == 0U ) return;
  fd_repair_blk_orphan_map_ele_insert( self->orphan_map, blk, self->blk_pool );
  blk->in_orphan_map = 1;
}

static void
orphan_map_remove( fd_repair_t *     self,
                   fd_repair_blk_t * blk ) {
  if( !blk->in_orphan_map ) return;
  fd_repair_blk_orphan_map_ele_remove_fast( self->orphan_map, blk, self->blk_pool );
  blk->in_orphan_map = 0;
}

static void
deliver_q_remove( fd_repair_t *     self,
                  fd_repair_blk_t * blk ) {
  if( !blk->in_deliver_q ) return;
  fd_repair_deliver_dlist_ele_remove( self->deliver_q, blk, self->blk_pool );
  blk->in_deliver_q = 0;
}

static void
deliver_q_push_tail( fd_repair_t *     self,
                     fd_repair_blk_t * blk ) {
  if( blk->in_deliver_q ) return;
  fd_repair_deliver_dlist_ele_push_tail( self->deliver_q, blk, self->blk_pool );
  blk->in_deliver_q = 1;
}

static void
deliver_q_push_head( fd_repair_t *     self,
                     fd_repair_blk_t * blk ) {
  if( blk->in_deliver_q ) {
    fd_repair_deliver_dlist_ele_remove( self->deliver_q, blk, self->blk_pool );
  }
  fd_repair_deliver_dlist_ele_push_head( self->deliver_q, blk, self->blk_pool );
  blk->in_deliver_q = 1;
}

/* LCRS tree primitives. */

static void
lcrs_link( fd_repair_t *     self,
           fd_repair_blk_t * parent,
           fd_repair_blk_t * child ) {
  fd_repair_blk_t * pool = self->blk_pool;
  orphan_map_remove( self, child );
  child->parent  = (uint)fd_repair_blk_pool_idx( pool, parent );
  child->sibling = parent->child;
  parent->child  = (uint)fd_repair_blk_pool_idx( pool, child );
}

static void
lcrs_unlink( fd_repair_t *     self,
             fd_repair_blk_t * blk ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  if( blk->parent == null_blk ) return;

  uint   idx  = (uint)fd_repair_blk_pool_idx( pool, blk );
  uint * link = &fd_repair_blk_pool_ele( pool, blk->parent )->child;
  while( *link != null_blk && *link != idx ) {
    link = &fd_repair_blk_pool_ele( pool, *link )->sibling;
  }
  if( *link == idx ) *link = blk->sibling;
  blk->parent  = null_blk;
  blk->sibling = null_blk;
}

static uint
slot_by_id_cnt( fd_repair_t const * self,
                ulong               slot ) {
  uint cnt = 0U;
  for( fd_repair_blk_t const * blk = fd_repair_blk_map_ele_query_const( self->blk_map, &slot, NULL, self->blk_pool );
       blk;
       blk = fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
    if( blk->is_by_id ) cnt++;
  }
  return cnt;
}

static fd_repair_blk_t *
blk_insert( fd_repair_t *     self,
            ulong             slot,
            fd_mr32_t const * dmr,
            int               is_by_id,
            uchar             role,
            int               is_notarized,
            int               is_finalized ) {
  FD_TEST( !is_by_id || role != FD_REPAIR_ROLE_EAGER );
  if( FD_UNLIKELY( !fd_repair_blk_pool_free( self->blk_pool ) ) ) return NULL;

  fd_repair_slot_meta_t * meta             = slot_meta_upsert( self, slot );
  fd_repair_blk_t *       blk              = fd_repair_blk_pool_ele_acquire( self->blk_pool );
  uint                    null_blk         = blk_idx_null( self );
  uint                    null_fec         = fec_idx_null( self );
  uint                    saved_gen        = blk->gen;
  uint                    saved_prio       = blk->treap.prio;
  uint *                  saved_fecs       = blk->fecs;
  ulong *                 saved_root_bmap  = blk->root_req_bmap;
  ulong *                 saved_shred_bmap = blk->shred_req_bmap;

  memset( blk, 0, sizeof(fd_repair_blk_t) );
  blk->gen                      = next_gen( saved_gen );
  blk->treap.prio               = saved_prio;
  blk->fecs                     = saved_fecs;
  blk->root_req_bmap            = saved_root_bmap;
  blk->shred_req_bmap           = saved_shred_bmap;

  blk->slot                     = slot;
  blk->dmr                      = *dmr;
  blk->role                     = role;
  blk->is_by_id                 = (uchar)(is_by_id ? 1 : 0);
  blk->has_dmr                  = (uchar)(is_by_id ? 1 : 0);
  blk->is_notarized             = (uchar)(is_notarized ? 1 : 0);
  blk->is_finalized             = (uchar)(is_finalized ? 1 : 0);
  blk->eager                    = (uchar)((!is_by_id && !meta->invalidated &&
                                           meta->final_blk_idx == null_blk && !meta->leader) ? 1 : 0);

  blk->parent                   = null_blk;
  blk->child                    = null_blk;
  blk->sibling                  = null_blk;
  blk->dead_fec_idx             = UINT_MAX;
  blk->parent_slot              = ULONG_MAX;
  blk->hdr_parent_slot          = ULONG_MAX;
  blk->telemetry.last_cmpl_fec_idx = UINT_MAX;

  for( ulong k=0UL; k<self->fec_blk_max; k++ ) {
    blk->fecs[ k ] = null_fec;
  }
  blk_clear_sched_flags( self, blk );

  fd_repair_blk_map_ele_insert( self->blk_map, blk, self->blk_pool );
  orphan_map_insert( self, blk );

  uint idx = (uint)fd_repair_blk_pool_idx( self->blk_pool, blk );
  if( !is_by_id ) {
    meta->eager_blk_idx = idx;
  }
  if( is_finalized ) {
    meta->final_blk_idx = idx;
  }

  fd_repair_blk_treap_insert( self, blk );
  return blk;
}

int
fd_repair_compute_dmr( fd_repair_t const *     self,
                       fd_repair_blk_t const * blk,
                       fd_mr32_t *             out_dmr ) {
  if( FD_UNLIKELY( !self || !blk || !out_dmr ) ) return -1;
  uint fec_set_cnt = blk->cmpl_fec_cnt;
  if( FD_UNLIKELY( !fec_set_cnt || (ulong)fec_set_cnt > self->fec_blk_max ) ) return -1;
  if( FD_UNLIKELY( blk->parent_slot == ULONG_MAX ) ) return -1;

  uint null_fec = fec_idx_null( self );
  uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, 0UL );

  fd_bmtree_node_t leaf[1];
  memset( leaf, 0, sizeof(leaf) );
  for( uint k=0U; k<fec_set_cnt; k++ ) {
    if( FD_UNLIKELY( blk->fecs[ k ] == null_fec ) ) return -1;
    fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ k ] );
    memcpy( leaf->hash, fec->mr.mr20.uc, FD_SHRED_MERKLE_NODE_SZ );
    fd_bmtree_commit_append( tree, leaf, 1UL );
  }

  fd_sha256_t sha[1];
  fd_sha256_init  ( sha );
  fd_sha256_append( sha, &blk->parent_slot,  sizeof(ulong)     );
  fd_sha256_append( sha, blk->parent_dmr.uc, sizeof(fd_mr32_t) );
  fd_sha256_append( sha, &fec_set_cnt,       sizeof(uint)      );
  fd_sha256_fini  ( sha, leaf->hash );
  fd_bmtree_commit_append( tree, leaf, 1UL );

  memcpy( out_dmr->uc, fd_bmtree_commit_fini( tree ), sizeof(fd_mr32_t) );
  return 0;
}

static void
mark_blk_cancelled( fd_repair_blk_t * blk,
                    int               reason,
                    long              ts ) {
  if( !blk->telemetry.cancelled_reason ) {
    blk->telemetry.cancelled_reason = (uchar)reason;
    blk->telemetry.cancelled_ts     = ts;
  }
}

static int
hdr_is_valid( ulong                     slot,
              ulong                     expected_parent_slot,
              fd_block_header_t const * hdr ) {
  fd_mr32_t hdr_dmr = mr32_from_hash( &hdr->parent_block_id );
  if( hdr->parent_slot != expected_parent_slot ) return 0;
  if( hdr->parent_slot >= slot ) return 0;
  if( mr32_is_zero( &hdr_dmr ) && !zero_parent_dmr_allowed( hdr->parent_slot ) ) return 0;
  return 1;
}

static void
blk_hard_kill( fd_repair_t *     self,
               fd_repair_blk_t * blk,
               int               reason,
               long              ts ) {
  blk->hard_dead = 1;
  mark_blk_cancelled( blk, reason, ts );
  blk_treap_remove( self, blk );
  deliver_q_remove( self, blk );
}

static int
blk_check_parent_off( fd_repair_t *           self,
                      fd_repair_blk_t *       blk,
                      fd_repair_fec_t const * fec,
                      long                    ts ) {
  if( !blk->is_by_id || blk->hard_dead ) return 1;
  if( blk->parent_off && blk->parent_off != fec->parent_off ) {
    blk_hard_kill( self, blk, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_PARENT_OFF_MISMATCH, ts );
    return 0;
  }
  if( !blk->parent_off ) blk->parent_off = fec->parent_off;
  return 1;
}

/* Validates FEC-0 BlockHeader and any FLH UpdateParent on a By-ID block
   before delivery.  Returns 1 if ready to deliver, 0 if held or
   consensus-invalid (hard_dead). */

static int
by_id_check_markers( fd_repair_t *     self,
                     fd_repair_blk_t * blk ) {
  if( blk->parent_slot == ULONG_MAX || !blk->cmpl_fec_cnt ) return 0;
  if( !blk->buff_fec_cnt ) return 0;

  fd_repair_fec_t const *    fec0 = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ 0 ] );
  fd_block_header_t const *  hdr  = fec_block_header( self, fec0 );
  fd_update_parent_t const * upd  = blk->init_fec_cnt
                                  ? fec_update_parent( self, fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ blk->init_fec_cnt ] ) )
                                  : NULL;

  int bad_hdr = 0;
  if( hdr ) {
    fd_mr32_t hdr_dmr = mr32_from_hash( &hdr->parent_block_id );
    blk->hdr_known       = 1;
    blk->hdr_parent_slot = hdr->parent_slot;
    blk->hdr_parent_dmr  = hdr_dmr;

    if( !hdr_is_valid( blk->slot, blk->slot - (ulong)fec0->parent_off, hdr ) ) bad_hdr = 1;
    if( upd ) {
      fd_mr32_t upd_dmr = mr32_from_hash( &upd->new_parent_block_id );
      if( upd->new_parent_slot > hdr->parent_slot ) bad_hdr = 1;
      if( upd->new_parent_slot == hdr->parent_slot && mr32_eq( &upd_dmr, &hdr_dmr ) ) bad_hdr = 1;
    }
  } else if( !fd_is_start_of_window( blk->slot ) ) {
    bad_hdr = 1;
  }

  if( FD_UNLIKELY( bad_hdr ) ) {
    blk_hard_kill( self, blk, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER, 0L );
    return 0;
  }

  if( upd ) {
    fd_mr32_t upd_dmr = mr32_from_hash( &upd->new_parent_block_id );
    if( !parents_match( self, upd->new_parent_slot, &upd_dmr, blk->parent_slot, &blk->parent_dmr ) ) {
      blk_hard_kill( self, blk, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_UPDATE_PARENT, 0L );
      return 0;
    }
    return 1;
  }

  if( !hdr ) return 0;
  fd_mr32_t hdr_dmr = mr32_from_hash( &hdr->parent_block_id );
  if( !parents_match( self, hdr->parent_slot, &hdr_dmr, blk->parent_slot, &blk->parent_dmr ) ) {
    if( !fd_is_start_of_window( blk->slot ) ) {
      blk_hard_kill( self, blk, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER, 0L );
    }
    return 0;
  }
  return 1;
}

static int
blk_check_deliverable( fd_repair_t *       self,
                       fd_repair_blk_t *   blk,
                       fd_repair_blk_t **  opt_redirect ) {
  if( opt_redirect ) *opt_redirect = NULL;
  if( FD_UNLIKELY( !blk || blk == self->root_blk ) ) return 0;
  if( FD_UNLIKELY( !slot_in_window( self, blk->slot ) ) ) return 0;
  if( FD_UNLIKELY( blk->hard_dead ) ) return 0;

  uint null_fec = fec_idx_null( self );
  uint null_blk = blk_idx_null( self );

  /* Post-delivery redelivery of the last FEC set with is_finalized
     (allowed even if dead so Replay's bhm_map hard-fork detector
     fires). */
  if( blk->delivered_all ) {
    if( blk->is_finalized && !blk->final_delivered && blk->has_dmr &&
        blk->cmpl_fec_cnt > 0U && blk->fecs[ blk->cmpl_fec_cnt - 1U ] != null_fec ) {
      return 1;
    }
    return 0;
  }

  if( blk->dead && !blk->reconsuming ) return 0;

  /* Parent-independent leader fast-path. */
  if( blk->is_leader && !blk->reconsuming ) {
    if( blk->cons_fec_cnt < blk->buff_fec_cnt ) {
      uint k       = blk->cons_fec_cnt;
      int  is_last = (blk->cmpl_fec_cnt != 0U && k + 1U == blk->cmpl_fec_cnt);
      if( is_last && !blk->has_dmr ) return 0;
      return 1;
    }
    if( blk->cons_fec_cnt == 0U && !blk->leader_first_deliv && blk->completed_fec_cnt > 0U ) {
      for( ulong j=0UL; j<self->fec_blk_max; j++ ) {
        if( blk->fecs[ j ] == null_fec ) continue;
        fd_repair_fec_t const * f = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ j ] );
        if( f->fec_complete && !f->slot_complete ) return 1;
      }
    }
    return 0;
  }

  fd_repair_slot_meta_t const * meta = fd_repair_slot_meta_query( self, blk->slot );
  if( FD_UNLIKELY( !meta ) ) return 0;
  if( !blk->is_by_id && !blk->has_dmr && meta->invalidated ) return 0;

  /* Hold optimistic prefix stream after prefix SLOT_DEAD until FLH
     UpdateParent rescues it. */
  if( blk->dead_fec_idx != UINT_MAX && blk->init_fec_cnt == 0U ) return 0;

  if( blk->parent == null_blk ) return 0;
  fd_repair_blk_t const * parent = fd_repair_blk_pool_ele_const( self->blk_pool, blk->parent );
  if( parent != self->root_blk && !parent->delivered_all ) return 0;

  if( blk->is_by_id ) {
    if( !by_id_check_markers( self, blk ) ) return 0;
  }

  /* Twin stream coexistence before eager completes: prevent opening both
     {slot, 0} and {slot, dmr} banks for the same honest block. */
  uint idx = (uint)fd_repair_blk_pool_idx( self->blk_pool, blk );
  if( blk->is_by_id && !blk->delivered_any && meta->eager_blk_idx != null_blk && meta->eager_blk_idx != idx ) {
    fd_repair_blk_t * eager = fd_repair_blk_pool_ele( self->blk_pool, meta->eager_blk_idx );
    int eager_prefix_dead   = (eager->dead_fec_idx != UINT_MAX && eager->init_fec_cnt == 0U);
    if( !meta->invalidated && !eager->dead && !eager_prefix_dead && !eager->has_dmr && eager->parent == blk->parent ) {
      int dup = 1;
      for( uint k=blk->cons_fec_cnt; dup && k<blk->buff_fec_cnt; k++ ) {
        dup = (eager->fecs[ k ] == blk->fecs[ k ]);
      }
      if( dup ) {
        if( opt_redirect ) *opt_redirect = eager;
        return 0;
      }
    }
  } else if( !blk->is_by_id && !blk->has_dmr && !blk->delivered_any ) {
    for( fd_repair_blk_t const * other = fd_repair_blk_map_ele_query_const( self->blk_map, &blk->slot, NULL, self->blk_pool );
         other;
         other = fd_repair_blk_map_ele_next_const( other, NULL, self->blk_pool ) ) {
      if( !other->is_by_id || other->dead || other->hard_dead || !other->delivered_any ) continue;
      if( other->parent != blk->parent ) continue;
      int compat = 1;
      for( uint k=0U; compat && k<blk->buff_fec_cnt; k++ ) {
        compat = (other->fecs[ k ] == null_fec || other->fecs[ k ] == blk->fecs[ k ]);
      }
      if( compat ) return 0;
    }
  }

  if( blk->cons_fec_cnt >= blk->buff_fec_cnt ) return 0;
  uint k       = blk->cons_fec_cnt;
  int  is_last = (blk->cmpl_fec_cnt != 0U && k + 1U == blk->cmpl_fec_cnt);
  if( is_last && !blk->has_dmr ) return 0;
  return 1;
}

/* O(depth) LCRS ancestry walk from blk to root_blk on
   REPLAY_SIG_MISSING_FEC.  Dead ancestors are redelivered so Replay can
   rebuild the chain, but a dead blk itself is not. */

static int
reconsume_ancestry( fd_repair_t *     self,
                    fd_repair_blk_t * blk ) {
  uint              null_blk = blk_idx_null( self );
  fd_repair_blk_t * chk      = blk;
  for( ulong hops=0UL; hops<=self->blk_max; hops++ ) {
    if( chk == self->root_blk ) break;
    if( !chk || chk->parent == null_blk ) return 0;
    if( chk->hard_dead || (chk == blk && chk->dead) ) return 0;
    if( chk != blk && (!chk->cmpl_fec_cnt || chk->buff_fec_cnt < chk->cmpl_fec_cnt) ) return 0;
    chk = fd_repair_blk_pool_ele( self->blk_pool, chk->parent );
  }
  if( chk != self->root_blk ) return 0;

  self->reconsume = 0;

  fd_repair_blk_t * top_anc = NULL;
  for( fd_repair_blk_t * anc = blk;
       anc && anc != self->root_blk;
       anc = fd_repair_blk_pool_ele( self->blk_pool, anc->parent ) ) {
    anc->cons_fec_cnt  = anc->init_fec_cnt;
    anc->delivered_all = 0;
    anc->reconsuming   = 1;
    deliver_q_remove( self, anc );
    for( uint c = anc->child; c != null_blk; c = self->blk_pool[ c ].sibling ) {
      deliver_q_remove( self, &self->blk_pool[ c ] );
    }
    top_anc = anc;
  }

  if( top_anc ) {
    deliver_q_push_head( self, top_anc );
    return 1;
  }
  return 0;
}

static void
consume( fd_repair_t *     self,
         fd_repair_blk_t * blk ) {
  fd_repair_blk_t * redirect = NULL;
  int ok = blk_check_deliverable( self, blk, &redirect );
  if( redirect ) {
    blk = redirect;
    ok  = blk_check_deliverable( self, blk, NULL );
  }
  if( !ok ) {
    deliver_q_remove( self, blk );
    return;
  }

  if( blk->is_leader && !blk->reconsuming ) {
    deliver_q_push_head( self, blk );
    return;
  }

  if( FD_UNLIKELY( self->reconsume ) ) {
    if( reconsume_ancestry( self, blk ) ) return;
  }

  if( blk->reconsuming ) {
    deliver_q_push_head( self, blk );
    return;
  }

  deliver_q_push_tail( self, blk );
}

static void
cascade( fd_repair_t *     self,
         fd_repair_blk_t * root ) {
  if( FD_UNLIKELY( !root ) ) return;
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_idx = blk_idx_null( self );
  uint              tidx     = (uint)fd_repair_blk_pool_idx( pool, root );
  uint              idx      = root->child;
  while( idx != null_idx ) {
    fd_repair_blk_t * blk = fd_repair_blk_pool_ele( pool, idx );
    consume( self, blk );
    if( blk->delivered_all && blk->child != null_idx ) {
      idx = blk->child;
      continue;
    }
    while( idx != tidx && fd_repair_blk_pool_ele( pool, idx )->sibling == null_idx ) {
      idx = fd_repair_blk_pool_ele( pool, idx )->parent;
    }
    if( idx == tidx ) break;
    idx = fd_repair_blk_pool_ele( pool, idx )->sibling;
  }
}

static void
blk_advance_buff( fd_repair_t *     self,
                  fd_repair_blk_t * blk ) {
  uint null_fec = fec_idx_null( self );
  uint end      = blk->cmpl_fec_cnt ? blk->cmpl_fec_cnt : (uint)self->fec_blk_max;
  while( blk->buff_fec_cnt < end &&
         blk->fecs[ blk->buff_fec_cnt ] != null_fec &&
         self->fec_pool[ blk->fecs[ blk->buff_fec_cnt ] ].fec_complete ) {
    blk->buff_fec_cnt++;
  }
}

static void
blk_progress( fd_repair_t *     self,
              fd_repair_blk_t * blk,
              long              ts ) {
  blk_advance_buff( self, blk );
  if( blk->cmpl_fec_cnt != 0U && blk->buff_fec_cnt == blk->cmpl_fec_cnt ) {
    if( !blk->telemetry.last_shred_ts ) blk->telemetry.last_shred_ts = ts;
    if( !fd_repair_blk_needs_repair( self, blk ) ) blk_treap_remove( self, blk );
    report_push( self, blk );
  }
  consume( self, blk );
  if( blk->delivered_all ) cascade( self, blk );
}

static void
wake_slot_peers( fd_repair_t *           self,
                 ulong                   slot,
                 fd_repair_blk_t const * skip ) {
  for( fd_repair_blk_t * other = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
       other;
       other = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( other, NULL, self->blk_pool ) ) {
    if( other != skip && !other->dead && !other->hard_dead ) {
      consume( self, other );
      if( other->delivered_all ) cascade( self, other );
    }
  }
}

static fd_repair_blk_t *
link_parent( fd_repair_t *     self,
             fd_repair_blk_t * blk ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  if( blk->parent != null_blk ) return fd_repair_blk_pool_ele( pool, blk->parent );
  if( blk->parent_slot == ULONG_MAX || blk->parent_slot < self->root ) return NULL;
  if( !blk->is_by_id && !blk->is_leader && !blk->hdr_known && blk->init_fec_cnt == 0U ) return NULL;
  if( blk->parent_slot != self->root &&
      !zero_parent_dmr_allowed( blk->parent_slot ) &&
      mr32_is_zero( &blk->parent_dmr ) ) {
    return NULL;
  }

  fd_repair_blk_t * parent = NULL;
  if( blk->parent_slot == self->root ) {
    if( self->root_blk && parents_match( self, blk->parent_slot, &blk->parent_dmr, self->root, &self->root_dmr ) ) {
      parent = self->root_blk;
    } else {
      return NULL;
    }
  } else {
    parent = blk_query_dmr( self, blk->parent_slot, &blk->parent_dmr, NULL );
  }
  if( !parent ) return NULL;

  lcrs_link( self, parent, blk );
  return parent;
}

static fd_repair_blk_t *
ensure_by_id_parent( fd_repair_t *     self,
                     ulong             slot,
                     fd_mr32_t const * blk_mr,
                     uchar             min_role,
                     int               is_notarized );

static void
propagate_to_parent( fd_repair_t *           self,
                     fd_repair_blk_t *       parent,
                     fd_repair_blk_t const * child ) {
  if( parent == self->root_blk ) return;
  if( !child->is_by_id && !child->is_notarized && !child->is_finalized ) return;
  if( child->is_notarized ) parent->is_notarized = 1;
  promote_role( self, parent, child->role );
}

static void
ensure_eager_parent( fd_repair_t * self,
                     ulong         parent_slot ) {
  if( parent_slot <= self->root || !slot_in_window( self, parent_slot ) ) return;
  uint                    null_blk = blk_idx_null( self );
  fd_repair_slot_meta_t * pmeta    = slot_meta_upsert( self, parent_slot );
  if( pmeta->eager_blk_idx == null_blk && pmeta->final_blk_idx == null_blk &&
      !pmeta->skipped && !pmeta->invalidated ) {
    blk_insert( self, parent_slot, &mr32_zero, 0, FD_REPAIR_ROLE_EAGER, 0, 0 );
  }
}

/* Links blk upward along verified ancestry and propagates scheduling
   priority (role) and is_notarized.  is_finalized is never inherited. */

static void
link_ancestors( fd_repair_t *     self,
                fd_repair_blk_t * blk ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  fd_repair_blk_t * top      = blk;

  for( ulong hops=0UL; hops<self->blk_max; hops++ ) {
    if( blk->parent_slot == ULONG_MAX || blk->parent_slot < self->root || blk->parent_slot >= blk->slot ) break;
    if( blk->parent_slot != self->root &&
        !zero_parent_dmr_allowed( blk->parent_slot ) &&
        mr32_is_zero( &blk->parent_dmr ) ) {
      break;
    }

    int               unlinked = (blk->parent == null_blk);
    fd_repair_blk_t * parent   = unlinked ? link_parent( self, blk ) : fd_repair_blk_pool_ele( pool, blk->parent );
    if( parent && unlinked ) top = blk;
    if( !parent ) {
      if( blk->parent_slot == self->root ) break;
      if( !blk->is_by_id && !blk->is_notarized && !blk->is_finalized ) break;
      uchar p_role = blk->role > FD_REPAIR_ROLE_NOTAR ? blk->role : FD_REPAIR_ROLE_NOTAR;
      parent = ensure_by_id_parent( self, blk->parent_slot, &blk->parent_dmr, p_role, blk->is_notarized );
      if( !parent ) break;
      fd_repair_blk_treap_insert( self, blk );
      top = blk;
    }

    propagate_to_parent( self, parent, blk );
    if( parent == self->root_blk ) break;
    blk = parent;
  }

  consume( self, top );
  if( top->delivered_all ) cascade( self, top );
}

static void
link_orphans( fd_repair_t *     self,
              fd_repair_blk_t * parent ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );

  fd_repair_blk_t * next;
  for( fd_repair_blk_t * blk = fd_repair_blk_orphan_map_ele_query( self->orphan_map, &parent->dmr, NULL, pool );
       blk;
       blk = next ) {
    next = (fd_repair_blk_t *)fd_repair_blk_orphan_map_ele_next_const( blk, NULL, pool );
    if( blk->parent_slot != parent->slot ) continue;
    lcrs_link( self, parent, blk );
    propagate_to_parent( self, parent, blk );
  }

  /* Legacy snapshot boot wildcard: link direct children of snap_slot
     whose parent_dmr holds the cluster DMR rather than manifest zero. */
  if( parent == self->root_blk && !self->snap_has_block_id && parent->slot == self->snap_slot ) {
    for( ulong off=1UL; off<self->slot_max; off++ ) {
      if( parent->slot > ULONG_MAX - off ) break;
      ulong s = parent->slot + off;
      for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &s, NULL, pool );
           blk;
           blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, pool ) ) {
        if( blk->parent != null_blk || blk->parent_slot != parent->slot ) continue;
        if( !blk->is_by_id && !blk->is_leader && !blk->hdr_known && blk->init_fec_cnt == 0U ) continue;
        lcrs_link( self, parent, blk );
      }
    }
  }
}

/* Releases a single unlinked leaf block (child and parent are null). */

static void
prune_single( fd_repair_t *     self,
              fd_repair_blk_t * blk ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  uint              idx      = (uint)fd_repair_blk_pool_idx( pool, blk );

  report_push( self, blk );
  deliver_q_remove( self, blk );
  blk_treap_remove( self, blk );
  blk_release_fecs( self, blk );
  orphan_map_remove( self, blk );

  fd_repair_slot_meta_t * meta = &self->slot_meta[ blk->slot % self->slot_max ];
  if( meta->slot == blk->slot ) {
    if( meta->eager_blk_idx == idx ) meta->eager_blk_idx = null_blk;
    if( meta->final_blk_idx == idx ) meta->final_blk_idx = null_blk;
  }

  fd_repair_blk_map_ele_remove_fast( self->blk_map, blk, pool );
  blk->gen = next_gen( blk->gen );
  fd_repair_blk_pool_ele_release( pool, blk );
}

/* Iteratively prunes root and its entire LCRS descendant subtree in
   O(subtree) time and O(1) stack space. */

static void
prune( fd_repair_t *     self,
       fd_repair_blk_t * root ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );

  lcrs_unlink( self, root );

  uint cur = (uint)fd_repair_blk_pool_idx( pool, root );
  while( cur != null_blk ) {
    fd_repair_blk_t * blk = fd_repair_blk_pool_ele( pool, cur );
    if( blk->child != null_blk ) {
      cur = blk->child;
      continue;
    }
    uint next = (blk->sibling != null_blk) ? blk->sibling : blk->parent;
    lcrs_unlink( self, blk );
    prune_single( self, blk );
    cur = next;
  }
}

static void
merge_req_telemetry( fd_repair_blk_t *       dst,
                     fd_repair_blk_t const * src ) {
  dst->telemetry.req_window_cnt    += src->telemetry.req_window_cnt;
  dst->telemetry.req_highest_cnt   += src->telemetry.req_highest_cnt;
  dst->telemetry.req_orphan_cnt    += src->telemetry.req_orphan_cnt;
  dst->telemetry.req_shred_bid_cnt += src->telemetry.req_shred_bid_cnt;
  dst->telemetry.req_parent_cnt    += src->telemetry.req_parent_cnt;
  dst->telemetry.req_fec_root_cnt  += src->telemetry.req_fec_root_cnt;
  dst->telemetry.shred_res_cnt     += src->telemetry.shred_res_cnt;
  dst->telemetry.parent_res_cnt    += src->telemetry.parent_res_cnt;
  dst->telemetry.fec_root_res_cnt  += src->telemetry.fec_root_res_cnt;

  if( src->telemetry.first_req_ts &&
      (!dst->telemetry.first_req_ts || src->telemetry.first_req_ts < dst->telemetry.first_req_ts) ) {
    dst->telemetry.first_req_ts = src->telemetry.first_req_ts;
  }
  if( src->telemetry.first_meta_res_ts &&
      (!dst->telemetry.first_meta_res_ts || src->telemetry.first_meta_res_ts < dst->telemetry.first_meta_res_ts) ) {
    dst->telemetry.first_meta_res_ts = src->telemetry.first_meta_res_ts;
  }
  if( src->telemetry.last_shred_res_ts > dst->telemetry.last_shred_res_ts ) {
    dst->telemetry.last_shred_res_ts = src->telemetry.last_shred_res_ts;
  }
  if( src->telemetry.first_shred_ts &&
      (!dst->telemetry.first_shred_ts || src->telemetry.first_shred_ts < dst->telemetry.first_shred_ts) ) {
    dst->telemetry.first_shred_ts = src->telemetry.first_shred_ts;
  }
}

static void
transfer_children( fd_repair_t *     self,
                   fd_repair_blk_t * dst,
                   fd_repair_blk_t * src ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  uint              next;
  for( uint c = src->child; c != null_blk; c = next ) {
    fd_repair_blk_t * child = fd_repair_blk_pool_ele( pool, c );
    next = child->sibling;
    lcrs_link( self, dst, child );
  }
  src->child = null_blk;
}

/* Stream-preserving bidirectional twin merge when eager completes its
   DMR:
   - If eager->delivered_any (or eager->is_leader), Replay already opened
     {slot, 0}: keep eager (is_by_id==0) and absorb notar.
   - Otherwise, keep notar (is_by_id==1, preserving any {slot, dmr}
     stream Replay already opened) and absorb eager's completed FECs. */

static fd_repair_blk_t *
dedup( fd_repair_t *     self,
       fd_repair_blk_t * eager,
       long              ts ) {
  fd_repair_blk_t * pool     = self->blk_pool;
  uint              null_blk = blk_idx_null( self );
  uint              null_fec = fec_idx_null( self );

  fd_repair_blk_t *       notar = blk_query_dmr( self, eager->slot, &eager->dmr, eager );
  fd_repair_slot_meta_t * meta  = slot_meta_upsert( self, eager->slot );
  if( !notar && meta->final_blk_idx != null_blk && !eager->is_leader ) {
    mark_blk_cancelled( eager, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_NOTARIZED_VERSION, ts );
    meta->invalidated = 1;
    prune( self, eager );
    return NULL;
  }
  if( !notar ) return eager;

  if( eager->delivered_any || eager->is_leader ) {
    uint eager_idx = (uint)fd_repair_blk_pool_idx( pool, eager );
    uint notar_idx = (uint)fd_repair_blk_pool_idx( pool, notar );

    transfer_children( self, eager, notar );
    if( notar->parent != null_blk && eager->parent == null_blk ) {
      lcrs_link( self, fd_repair_blk_pool_ele( pool, notar->parent ), eager );
    }

    if( notar->is_notarized       ) eager->is_notarized       = 1;
    if( notar->is_finalized       ) eager->is_finalized       = 1;
    if( notar->rserve_sent        ) eager->rserve_sent        = 1;
    if( notar->telemetry.reported ) eager->telemetry.reported = 1;
    if( !eager->hint_cnt && notar->hint_cnt ) {
      fd_repair_blk_set_hints( eager, notar->hint_epoch, notar->hint_peers, notar->hint_cnt );
    }
    if( meta->final_blk_idx == notar_idx ) meta->final_blk_idx = eager_idx;

    uchar target_role = notar->role > eager->role ? notar->role : eager->role;
    merge_req_telemetry( eager, notar );
    notar->telemetry.reported = 1;
    prune( self, notar );

    if( target_role > eager->role ) promote_role( self, eager, target_role );
    if( !fd_repair_blk_needs_repair( self, eager ) ) blk_treap_remove( self, eager );
    link_ancestors( self, eager );
    return eager;
  }

  /* Keep notar (is_by_id==1) and transfer eager's completed state into
     notar. */
  if( notar->parent_slot == ULONG_MAX ) {
    orphan_map_remove( self, notar );
    notar->parent_slot = eager->parent_slot;
    notar->parent_dmr  = eager->parent_dmr;
    orphan_map_insert( self, notar );
  }
  notar->cmpl_fec_cnt = eager->cmpl_fec_cnt;
  if( eager->hdr_known && !notar->hdr_known ) {
    notar->hdr_known       = 1;
    notar->hdr_parent_slot = eager->hdr_parent_slot;
    notar->hdr_parent_dmr  = eager->hdr_parent_dmr;
  }
  if( !notar->parent_off ) notar->parent_off = eager->parent_off;

  for( uint k=0U; k<eager->cmpl_fec_cnt; k++ ) {
    uint fidx = eager->fecs[ k ];
    if( fidx != null_fec && notar->fecs[ k ] == null_fec ) {
      notar->fecs[ k ] = fidx;
      self->fec_pool[ fidx ].is_notar = 1;
      notar->completed_fec_cnt++;
    }
  }
  notar->buff_fec_cnt = eager->cmpl_fec_cnt;
  if( eager->init_fec_cnt != 0U && notar->init_fec_cnt == 0U ) {
    notar->init_fec_cnt = eager->init_fec_cnt;
    notar->cons_fec_cnt = fd_uint_max( notar->cons_fec_cnt, notar->init_fec_cnt );
  }

  transfer_children( self, notar, eager );
  if( notar->parent == null_blk && eager->parent != null_blk ) {
    lcrs_link( self, fd_repair_blk_pool_ele( pool, eager->parent ), notar );
  }

  merge_req_telemetry( notar, eager );
  notar->telemetry.turbine_shred_cnt   = fd_uint_max( notar->telemetry.turbine_shred_cnt,   eager->telemetry.turbine_shred_cnt   );
  notar->telemetry.parity_shred_cnt    = fd_uint_max( notar->telemetry.parity_shred_cnt,    eager->telemetry.parity_shred_cnt    );
  notar->telemetry.repair_shred_cnt    = fd_uint_max( notar->telemetry.repair_shred_cnt,    eager->telemetry.repair_shred_cnt    );
  notar->telemetry.recovered_shred_cnt = fd_uint_max( notar->telemetry.recovered_shred_cnt, eager->telemetry.recovered_shred_cnt );
  if( eager->rserve_sent        ) notar->rserve_sent        = 1;
  if( eager->telemetry.reported ) notar->telemetry.reported = 1;

  meta->invalidated         = 1;
  eager->telemetry.reported = 1;
  prune( self, eager );
  if( !fd_repair_blk_needs_repair( self, notar ) ) blk_treap_remove( self, notar );
  link_ancestors( self, notar );
  return notar;
}

/* Validates the UpdateParent marker at fec_idx on every Turbine and
   By-ID block of slot and switches parent when valid. */

static void
update_parent( fd_repair_t * self,
               ulong         slot,
               uint          fec_idx,
               long          ts ) {
  if( FD_UNLIKELY( !fec_idx || (ulong)fec_idx >= self->fec_blk_max ) ) return;
  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );
  fd_repair_blk_t *       pool     = self->blk_pool;
  uint                    null_blk = blk_idx_null( self );
  uint                    null_fec = fec_idx_null( self );

  fd_repair_blk_t * next;
  for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, pool );
       blk;
       blk = next ) {
    next = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, pool );

    if( blk->hard_dead || blk->dead ) continue;
    if( blk->fecs[ fec_idx - 1U ] == null_fec || blk->fecs[ fec_idx ] == null_fec ) continue;

    fd_repair_fec_t const * prev_fec = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ fec_idx - 1U ] );
    fd_repair_fec_t const * next_fec = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ fec_idx      ] );
    if( !prev_fec->data_complete ) continue;
    if( !next_fec->is_update_parent ) continue;
    if( blk->init_fec_cnt == fec_idx ) continue;

    int is_eager = !blk->is_by_id;
    if( is_eager && meta->invalidated && !blk->is_leader ) continue;

    int                        bad     = !fd_is_start_of_window( slot );
    fd_update_parent_t const * upd     = bad ? NULL : fec_update_parent( self, next_fec );
    if( !bad && !upd ) continue;
    fd_mr32_t                  upd_dmr = {0};

    if( !bad ) {
      upd_dmr = mr32_from_hash( &upd->new_parent_block_id );
      if( blk->init_fec_cnt != 0U ) bad = 1;
      if( upd->new_parent_slot < self->root ) bad = 1;
      if( upd->new_parent_slot >= slot ) bad = 1;
      if( upd->new_parent_slot > slot - (ulong)next_fec->parent_off ) bad = 1;
      if( mr32_is_zero( &upd_dmr ) && !zero_parent_dmr_allowed( upd->new_parent_slot ) ) bad = 1;
      if( blk->hdr_known ) {
        if( upd->new_parent_slot > blk->hdr_parent_slot ) bad = 1;
        if( upd->new_parent_slot == blk->hdr_parent_slot && mr32_eq( &upd_dmr, &blk->hdr_parent_dmr ) ) bad = 1;
      }
      if( !is_eager && blk->parent_slot != ULONG_MAX ) {
        if( !parents_match( self, upd->new_parent_slot, &upd_dmr, blk->parent_slot, &blk->parent_dmr ) ) {
          bad = 1;
        }
      }
    }

    if( FD_UNLIKELY( bad ) ) {
      if( blk->is_leader ) continue;
      if( !is_eager ) {
        blk_hard_kill( self, blk, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_UPDATE_PARENT, ts );
      } else {
        fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_UPDATE_PARENT, ts );
      }
      continue;
    }

    if( !is_eager ) {
      blk->init_fec_cnt = fec_idx;
      blk->cons_fec_cnt = fd_uint_max( blk->cons_fec_cnt, fec_idx );
      consume( self, blk );
      if( blk->delivered_all ) cascade( self, blk );
      continue;
    }

    /* Positional Turbine UpdateParent: re-link parent and rescue prefix
       SLOT_DEAD. */
    if( blk->parent != null_blk ) lcrs_unlink( self, blk );
    else                          orphan_map_remove( self, blk );

    deliver_q_remove( self, blk );
    blk->parent_slot  = upd->new_parent_slot;
    blk->parent_dmr   = upd_dmr;
    blk->init_fec_cnt = fec_idx;
    blk->cons_fec_cnt = fd_uint_max( blk->cons_fec_cnt, fec_idx );
    if( blk->dead_fec_idx != UINT_MAX && blk->dead_fec_idx < fec_idx * FD_FEC_SHRED_CNT ) {
      blk->dead_fec_idx = UINT_MAX;
    }

    orphan_map_insert( self, blk );
    if( link_parent( self, blk ) ) {
      consume( self, blk );
      if( blk->delivered_all ) cascade( self, blk );
      continue;
    }

    ensure_eager_parent( self, blk->parent_slot );
    fd_repair_blk_treap_insert( self, blk );
    if( blk->is_leader ) consume( self, blk );
  }
}

FD_FN_CONST ulong
fd_repair_align( void ) {
  return fd_ulong_max( alignof(fd_repair_t), FD_REPAIR_ALIGN );
}

FD_FN_CONST ulong
fd_repair_footprint( ulong slot_max,
                     ulong fec_max,
                     ulong fec_blk_max ) {
  if( FD_UNLIKELY( !slot_max || !fec_max || !fec_blk_max ) ) return 0UL;
  if( FD_UNLIKELY( fec_blk_max > (ulong)(UINT_MAX / FD_FEC_SHRED_CNT) ) ) return 0UL;
  if( FD_UNLIKELY( slot_max > ((ulong)(UINT_MAX - 1U) / (4UL * (FD_VOTOR_EQVOC_MAX + 1UL))) ) ) return 0UL;

  ulong blk_max = (FD_VOTOR_EQVOC_MAX + 1UL) * slot_max;
  if( FD_UNLIKELY( slot_max > (ULONG_MAX - fec_max) / FD_REPAIR_INC_FEC_PER_SLOT ) ) return 0UL;
  ulong fec_total_max = fec_max + FD_REPAIR_INC_FEC_PER_SLOT * slot_max;
  if( FD_UNLIKELY( fec_total_max >= (ulong)UINT_MAX ) ) return 0UL;

  ulong marker_max = fd_ulong_max( 4UL * blk_max, 512UL );
  ulong bmap_words = (fec_blk_max + 63UL) / 64UL;
  ulong blk_chains = fd_repair_blk_map_chain_cnt_est( blk_max );
  ulong orp_chains = fd_repair_blk_orphan_map_chain_cnt_est( blk_max );
  ulong fec_chains = fd_repair_fec_map_chain_cnt_est( fec_total_max );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, fd_repair_align(),                 sizeof(fd_repair_t)                                     );
  l = FD_LAYOUT_APPEND( l, alignof(fd_repair_slot_meta_t),    sizeof(fd_repair_slot_meta_t) * slot_max                );
  l = FD_LAYOUT_APPEND( l, fd_repair_blk_pool_align(),        fd_repair_blk_pool_footprint( blk_max )                 );
  l = FD_LAYOUT_APPEND( l, alignof(uint),                     sizeof(uint)  * blk_max * fec_blk_max                   );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),                    sizeof(ulong) * blk_max * bmap_words * 2UL              );
  l = FD_LAYOUT_APPEND( l, fd_repair_blk_map_align(),         fd_repair_blk_map_footprint( blk_chains )               );
  l = FD_LAYOUT_APPEND( l, fd_repair_blk_orphan_map_align(),  fd_repair_blk_orphan_map_footprint( orp_chains )        );
  l = FD_LAYOUT_APPEND( l, fd_repair_fec_pool_align(),        fd_repair_fec_pool_footprint( fec_total_max )           );
  l = FD_LAYOUT_APPEND( l, fd_repair_fec_map_align(),         fd_repair_fec_map_footprint( fec_chains )               );
  l = FD_LAYOUT_APPEND( l, fd_repair_marker_pool_align(),     fd_repair_marker_pool_footprint( marker_max )           );
  l = FD_LAYOUT_APPEND( l, fd_repair_deliver_dlist_align(),   fd_repair_deliver_dlist_footprint()                     );
  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    l = FD_LAYOUT_APPEND( l, fd_repair_treap_align(),         fd_repair_treap_footprint( blk_max )                    );
  }
  l = FD_LAYOUT_APPEND( l, alignof(fd_repair_report_t),       sizeof(fd_repair_report_t) * FD_REPAIR_REPORT_MAX       );
  return FD_LAYOUT_FINI( l, fd_repair_align() );
}

void *
fd_repair_new( void * shmem,
               ulong  slot_max,
               ulong  fec_max,
               ulong  fec_blk_max,
               ulong  seed ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_repair_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  ulong footprint = fd_repair_footprint( slot_max, fec_max, fec_blk_max );
  if( FD_UNLIKELY( !footprint ) ) {
    FD_LOG_WARNING(( "bad footprint (%lu, %lu, %lu)", slot_max, fec_max, fec_blk_max ));
    return NULL;
  }

  ulong blk_max       = (FD_VOTOR_EQVOC_MAX + 1UL) * slot_max;
  ulong fec_total_max = fec_max + FD_REPAIR_INC_FEC_PER_SLOT * slot_max;
  ulong marker_max    = fd_ulong_max( 4UL * blk_max, 512UL );
  ulong bmap_words    = (fec_blk_max + 63UL) / 64UL;
  ulong blk_chains    = fd_repair_blk_map_chain_cnt_est( blk_max );
  ulong orp_chains    = fd_repair_blk_orphan_map_chain_cnt_est( blk_max );
  ulong fec_chains    = fd_repair_fec_map_chain_cnt_est( fec_total_max );

  fd_memset( shmem, 0, footprint );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_repair_t * repair = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_align(),                sizeof(fd_repair_t)                             );
  void * slot_meta     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_slot_meta_t),   sizeof(fd_repair_slot_meta_t) * slot_max        );
  void * blk_pool      = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_blk_pool_align(),       fd_repair_blk_pool_footprint( blk_max )         );
  uint * blk_fecs      = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    sizeof(uint)  * blk_max * fec_blk_max           );
  ulong * blk_bmaps    = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),                   sizeof(ulong) * blk_max * bmap_words * 2UL      );
  void * blk_map       = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_blk_map_align(),        fd_repair_blk_map_footprint( blk_chains )       );
  void * orphan_map    = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_blk_orphan_map_align(), fd_repair_blk_orphan_map_footprint( orp_chains ) );
  void * fec_pool      = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_fec_pool_align(),       fd_repair_fec_pool_footprint( fec_total_max )   );
  void * fec_map       = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_fec_map_align(),        fd_repair_fec_map_footprint( fec_chains )       );
  void * marker_pool   = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_marker_pool_align(),    fd_repair_marker_pool_footprint( marker_max )   );
  void * deliver_q     = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_deliver_dlist_align(),  fd_repair_deliver_dlist_footprint()             );
  void * treap_mem[ FD_REPAIR_ROLE_CNT ];
  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    treap_mem[ r ]     = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_treap_align(),          fd_repair_treap_footprint( blk_max )            );
  }
  void * report_q      = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_report_t),      sizeof(fd_repair_report_t) * FD_REPAIR_REPORT_MAX );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, fd_repair_align() ) == (ulong)shmem + footprint );

  repair->root              = ULONG_MAX;
  repair->snap_has_block_id = 1;
  repair->slot_max          = slot_max;
  repair->blk_max           = blk_max;
  repair->fec_max           = fec_total_max;
  repair->fec_blk_max       = fec_blk_max;
  repair->fec_bmap_words    = bmap_words;
  repair->slot_meta         = (fd_repair_slot_meta_t *)slot_meta;

  for( ulong i=0UL; i<slot_max; i++ ) {
    repair->slot_meta[ i ].slot = ULONG_MAX;
  }

  repair->blk_pool    = fd_repair_blk_pool_join( fd_repair_blk_pool_new( blk_pool, blk_max ) );
  repair->blk_map     = fd_repair_blk_map_join( fd_repair_blk_map_new( blk_map, blk_chains, seed ^ 0x1111UL ) );
  repair->orphan_map  = fd_repair_blk_orphan_map_join( fd_repair_blk_orphan_map_new( orphan_map, orp_chains, seed ^ 0x2222UL ) );
  repair->fec_pool    = fd_repair_fec_pool_join( fd_repair_fec_pool_new( fec_pool, fec_total_max ) );
  repair->fec_map     = fd_repair_fec_map_join( fd_repair_fec_map_new( fec_map, fec_chains, seed ^ 0x3333UL ) );
  repair->marker_pool = fd_repair_marker_pool_join( fd_repair_marker_pool_new( marker_pool, marker_max ) );
  repair->deliver_q   = fd_repair_deliver_dlist_join( fd_repair_deliver_dlist_new( deliver_q ) );
  repair->report_q    = (fd_repair_report_t *)report_q;

  fd_repair_treap_seed( repair->blk_pool, blk_max, seed ^ 0x4444UL );
  for( ulong i=0UL; i<blk_max; i++ ) {
    repair->blk_pool[ i ].gen            = 1U;
    repair->blk_pool[ i ].fecs           = blk_fecs + i * fec_blk_max;
    repair->blk_pool[ i ].root_req_bmap  = blk_bmaps + (2UL * i) * bmap_words;
    repair->blk_pool[ i ].shred_req_bmap = blk_bmaps + (2UL * i + 1UL) * bmap_words;
  }

  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    repair->treaps[ r ] = fd_repair_treap_join( fd_repair_treap_new( treap_mem[ r ], blk_max ) );
  }

  return shmem;
}

fd_repair_t *
fd_repair_join( void * shrepair ) {
  if( FD_UNLIKELY( !shrepair || !fd_ulong_is_aligned( (ulong)shrepair, fd_repair_align() ) ) ) return NULL;
  return (fd_repair_t *)shrepair;
}

void *
fd_repair_leave( fd_repair_t const * self ) {
  return (void *)self;
}

void *
fd_repair_delete( void * shrepair ) {
  if( FD_UNLIKELY( !shrepair || !fd_ulong_is_aligned( (ulong)shrepair, fd_repair_align() ) ) ) return NULL;
  return shrepair;
}

static fd_repair_blk_t *
init_root_blk( fd_repair_t *     self,
               ulong             root,
               fd_mr32_t const * root_blk_mr ) {
  fd_repair_blk_t * blk = blk_insert( self, root, root_blk_mr, 1, FD_REPAIR_ROLE_FINAL, 1, 1 );
  FD_TEST( blk );
  blk->telemetry.reported = 1;
  blk->delivered_all      = 1;
  blk->final_delivered    = 1;
  blk->eager              = 0;
  blk_treap_remove( self, blk );
  orphan_map_remove( self, blk );
  fd_repair_slot_meta_t * meta = slot_meta_upsert( self, root );
  meta->eager_blk_idx = blk_idx_null( self );
  meta->final_blk_idx = (uint)fd_repair_blk_pool_idx( self->blk_pool, blk );
  return blk;
}

void
fd_repair_init( fd_repair_t *     self,
                ulong             root,
                fd_mr32_t const * root_blk_mr,
                int               snap_has_block_id ) {
  if( FD_UNLIKELY( !self || !root_blk_mr || root == ULONG_MAX ) ) return;
  if( self->root != ULONG_MAX ) fd_repair_fini( self );

  self->snap_slot         = root;
  self->snap_has_block_id = snap_has_block_id ? 1 : 0;
  self->root_dmr          = *root_blk_mr;
  self->root              = root;
  self->catchup_slot      = root;
  self->root_blk          = init_root_blk( self, root, root_blk_mr );
}

void
fd_repair_fini( fd_repair_t * self ) {
  if( FD_UNLIKELY( !self ) ) return;
  for( ulong i=0UL; i<self->slot_max; i++ ) {
    self->slot_meta[ i ].slot = ULONG_MAX;
  }
  fd_repair_blk_map_reset( self->blk_map );
  fd_repair_blk_orphan_map_reset( self->orphan_map );
  fd_repair_blk_pool_reset( self->blk_pool );
  fd_repair_fec_map_reset( self->fec_map );
  fd_repair_fec_pool_reset( self->fec_pool );
  fd_repair_marker_pool_reset( self->marker_pool );
  fd_repair_deliver_dlist_remove_all( self->deliver_q, self->blk_pool );

  ulong blk_max = self->blk_max;
  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    self->treaps[ r ] = fd_repair_treap_join( fd_repair_treap_new( fd_repair_treap_leave( self->treaps[ r ] ), blk_max ) );
  }

  for( ulong i=0UL; i<blk_max; i++ ) {
    self->blk_pool[ i ].gen = next_gen( self->blk_pool[ i ].gen );
  }

  self->root                      = ULONG_MAX;
  self->root_dmr                  = mr32_zero;
  self->root_blk                  = NULL;
  self->snap_slot                 = 0UL;
  self->snap_has_block_id         = 1;
  self->catchup_slot              = 0UL;
  self->highest_fec_complete_slot = 0UL;
  self->reconsume                 = 0;
  self->report_head               = 0UL;
  self->report_cnt                = 0UL;
  self->report_drop_cnt           = 0UL;
}

void
fd_repair_missing_fec( fd_repair_t * self ) {
  if( FD_UNLIKELY( !self || self->root == ULONG_MAX ) ) return;
  self->reconsume = 1;
  if( !fd_repair_deliver_dlist_is_empty( self->deliver_q, self->blk_pool ) ) {
    fd_repair_blk_t * head = fd_repair_deliver_dlist_ele_peek_head( self->deliver_q, self->blk_pool );
    if( !(head->is_leader && !head->reconsuming) ) {
      reconsume_ancestry( self, head );
    }
  }
}

void
fd_repair_blk_dead( fd_repair_t *     self,
                    ulong             slot,
                    fd_mr32_t const * blk_mr,
                    uint              latest_fec_idx ) {
  if( FD_UNLIKELY( !self || !blk_mr || !slot_in_window( self, slot ) ) ) return;

  fd_repair_blk_t * dead = fd_repair_blk_query( self, slot, blk_mr );
  if( !dead || dead->is_leader ) return;

  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );
  int                     is_eager = !dead->is_by_id;

  if( latest_fec_idx != UINT_MAX && is_eager && fd_is_start_of_window( slot ) ) {
    if( dead->init_fec_cnt ) {
      if( latest_fec_idx < dead->init_fec_cnt * FD_FEC_SHRED_CNT ) return;
    } else if( !dead->has_dmr ) {
      dead->dead_fec_idx = latest_fec_idx;
      deliver_q_remove( self, dead );
      wake_slot_peers( self, slot, dead );
      return;
    }
  }

  dead->dead         = 1;
  dead->dead_fec_idx = UINT_MAX;
  dead->reconsuming  = 0;
  blk_treap_remove( self, dead );
  if( !(dead->delivered_all && dead->is_finalized && !dead->final_delivered) ) {
    deliver_q_remove( self, dead );
  }

  if( is_eager && !meta->invalidated ) {
    meta->invalidated = 1;
    dead->eager       = 0;
  }

  wake_slot_peers( self, slot, dead );
}

static fd_repair_blk_t *
ensure_by_id_parent( fd_repair_t *     self,
                     ulong             slot,
                     fd_mr32_t const * blk_mr,
                     uchar             min_role,
                     int               is_notarized ) {
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;
  if( FD_UNLIKELY( mr32_is_zero( blk_mr ) ) ) return NULL;

  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );
  uint                    null_blk = blk_idx_null( self );
  if( meta->skipped ) return NULL;

  fd_repair_blk_t * dup = blk_query_dmr( self, slot, blk_mr, NULL );
  if( dup ) {
    if( is_notarized ) dup->is_notarized = 1;
    promote_role( self, dup, min_role );
    return dup;
  }

  if( meta->final_blk_idx != null_blk ) return NULL;
  if( slot_by_id_cnt( self, slot ) >= FD_VOTOR_EQVOC_MAX ) return NULL;

  fd_repair_blk_t * blk = blk_insert( self, slot, blk_mr, 1, min_role, is_notarized, 0 );
  if( !blk ) return NULL;
  link_orphans( self, blk );
  return blk;
}

fd_repair_blk_t *
fd_repair_blk_finalized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr,
                         long              ts ) {
  if( FD_UNLIKELY( !self || !blk_mr || mr32_is_zero( blk_mr ) ) ) return NULL;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;

  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );
  fd_repair_blk_t *       pool     = self->blk_pool;
  uint                    null_blk = blk_idx_null( self );
  if( FD_UNLIKELY( meta->skipped ) ) return NULL;

  if( meta->final_blk_idx != null_blk ) {
    fd_repair_blk_t * existing = fd_repair_blk_pool_ele( pool, meta->final_blk_idx );
    FD_CHECK_CRIT( mr32_eq( &existing->dmr, blk_mr ), "consensus safety violation" );
    return existing;
  }

  fd_repair_blk_t * final = blk_query_dmr( self, slot, blk_mr, NULL );

  /* Prune competing By-ID and invalidated/mismatched eager blocks first
     so finalization always has blk_pool space even if the slot is full
     of equivocations. */
  for(;;) {
    fd_repair_blk_t * victim = NULL;
    for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, pool );
         blk;
         blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, pool ) ) {
      if( blk == final ) continue;
      uint bidx = (uint)fd_repair_blk_pool_idx( pool, blk );
      if( meta->eager_blk_idx == bidx && !meta->invalidated && !blk->has_dmr ) continue;
      victim = blk;
      break;
    }
    if( !victim ) break;
    mark_blk_cancelled( victim, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_NOTARIZED_VERSION, ts );
    prune( self, victim );
  }

  if( !final ) {
    final = blk_insert( self, slot, blk_mr, 1, FD_REPAIR_ROLE_FINAL, 1, 1 );
    if( FD_UNLIKELY( !final ) ) return NULL;
    link_orphans( self, final );
  } else {
    final->is_notarized = 1;
    final->is_finalized = 1;
    meta->final_blk_idx = (uint)fd_repair_blk_pool_idx( pool, final );
    promote_role( self, final, FD_REPAIR_ROLE_FINAL );
  }

  link_ancestors( self, final );
  consume( self, final );
  return final;
}

fd_repair_blk_t *
fd_repair_blk_notarized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr ) {
  if( FD_UNLIKELY( !self || !blk_mr || mr32_is_zero( blk_mr ) ) ) return NULL;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;

  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );
  uint                    null_blk = blk_idx_null( self );
  if( meta->final_blk_idx != null_blk || meta->skipped ) return NULL;

  fd_repair_blk_t * dup = blk_query_dmr( self, slot, blk_mr, NULL );
  if( dup ) {
    dup->is_notarized = 1;
    promote_role( self, dup, FD_REPAIR_ROLE_NOTAR );
    link_ancestors( self, dup );
    return NULL;
  }

  if( FD_UNLIKELY( slot_by_id_cnt( self, slot ) >= FD_VOTOR_EQVOC_MAX ) ) return NULL;

  fd_repair_blk_t * blk = blk_insert( self, slot, blk_mr, 1, FD_REPAIR_ROLE_NOTAR, 1, 0 );
  if( !blk ) return NULL;
  link_orphans( self, blk );
  return blk;
}

fd_repair_blk_t *
fd_repair_blk_parented( fd_repair_t *     self,
                        ulong             slot,
                        fd_mr32_t const * blk_mr,
                        ulong             parent_slot,
                        fd_mr32_t const * parent_dmr,
                        uint              fec_set_cnt,
                        long              ts ) {
  if( FD_UNLIKELY( !self || !blk_mr || !parent_dmr ) ) return NULL;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;
  if( FD_UNLIKELY( !fec_set_cnt || (ulong)fec_set_cnt > self->fec_blk_max ) ) return NULL;

  fd_repair_blk_t * blk = blk_query_dmr( self, slot, blk_mr, NULL );
  if( FD_UNLIKELY( !blk ) ) return NULL;

  blk->telemetry.parent_res_cnt++;
  if( !blk->telemetry.first_meta_res_ts && ts > 0L ) {
    blk->telemetry.first_meta_res_ts = ts;
  }

  if( blk->parent_slot != ULONG_MAX ) return NULL;
  if( parent_slot >= slot || parent_slot < self->root ) return NULL;
  if( mr32_is_zero( parent_dmr ) && !zero_parent_dmr_allowed( parent_slot ) ) return NULL;

  orphan_map_remove( self, blk );
  blk->parent_slot  = parent_slot;
  blk->parent_dmr   = *parent_dmr;
  blk->cmpl_fec_cnt = fec_set_cnt;
  orphan_map_insert( self, blk );

  blk_advance_buff( self, blk );
  fd_repair_blk_treap_insert( self, blk );

  /* Validate any UpdateParent marker that arrived before
     ParentAndFecSetCount. */
  if( fd_is_start_of_window( slot ) ) {
    uint null_fec = fec_idx_null( self );
    for( uint j=1U; j<fec_set_cnt; j++ ) {
      if( blk->fecs[ j - 1U ] != null_fec && blk->fecs[ j ] != null_fec ) {
        update_parent( self, slot, j, ts );
        if( blk->hard_dead ) return NULL;
      }
    }
  }

  fd_repair_blk_t * parent  = link_parent( self, blk );
  fd_repair_blk_t * created = NULL;
  if( !parent && parent_slot > self->root ) {
    uchar p_role = blk->role > FD_REPAIR_ROLE_NOTAR ? blk->role : FD_REPAIR_ROLE_NOTAR;
    parent  = ensure_by_id_parent( self, parent_slot, parent_dmr, p_role, blk->is_notarized );
    created = parent;
  }

  if( parent ) {
    propagate_to_parent( self, parent, blk );
    blk_progress( self, blk, ts );
    if( !created && parent != self->root_blk ) link_ancestors( self, parent );
  }
  return created;
}

void
fd_repair_slot_catchup( fd_repair_t * self,
                        ulong         slot ) {
  if( FD_UNLIKELY( !self || self->root == ULONG_MAX ) ) return;
  ulong max_slot = (self->root <= ULONG_MAX - self->slot_max) ? (self->root + self->slot_max) : ULONG_MAX;
  ulong end      = fd_ulong_min( slot, max_slot );
  ulong start    = fd_ulong_max( self->root + 1UL, self->catchup_slot );
  uint  null_blk = blk_idx_null( self );

  for( ulong s = start; s < end; s++ ) {
    fd_repair_slot_meta_t * meta = slot_meta_upsert( self, s );
    if( meta->skipped || meta->invalidated ||
        meta->final_blk_idx != null_blk || meta->eager_blk_idx != null_blk ) {
      continue;
    }
    fd_repair_blk_t * blk = blk_insert( self, s, &mr32_zero, 0, FD_REPAIR_ROLE_EAGER, 0, 0 );
    if( blk ) blk->is_catchup = 1;
  }
  if( end > self->catchup_slot ) self->catchup_slot = end;
}

static uchar const *
data_shred_payload( fd_shred_t const * shred,
                    ulong *            out_sz ) {
  *out_sz = 0UL;
  if( !fd_shred_is_data( fd_shred_type( shred->variant ) ) ) return NULL;
  if( (ulong)shred->data.size < FD_SHRED_DATA_HEADER_SZ ) return NULL;
  if( (ulong)shred->data.size > FD_SHRED_MIN_SZ ) return NULL;
  *out_sz = (ulong)shred->data.size - FD_SHRED_DATA_HEADER_SZ;
  return fd_shred_data_payload( shred );
}

static void
fec_apply_markers( fd_repair_t *              self,
                   fd_repair_fec_t *          fec,
                   ulong                      slot,
                   uint                       fec_idx,
                   ushort                     parent_off,
                   fd_update_parent_t const * upd,
                   int                        data_complete,
                   long                       ts ) {
  if( upd && fec_idx > 0U ) {
    if( fec_set_update_parent( self, fec, upd, 0 ) ) {
      fec->parent_off = parent_off;
      update_parent( self, slot, fec_idx, ts );
    }
  }
  if( data_complete ) {
    fec->data_complete = 1;
    update_parent( self, slot, fec_idx + 1U, ts );
  }
}

static void
shred_insert_internal( fd_repair_t *              self,
                       fd_shred_t const *         shred,
                       fd_mr32_t const *          fec_mr,
                       int                        has_payload,
                       int                        is_leader,
                       int                        is_duplicate,
                       int                        is_repair,
                       fd_block_header_t const *  opt_hdr,
                       fd_update_parent_t const * opt_upd,
                       long                       ts ) {
  if( FD_UNLIKELY( !self || !shred || !fec_mr ) ) return;
  ulong slot = shred->slot;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return;
  if( FD_UNLIKELY( fd_shred_is_code( fd_shred_type( shred->variant ) ) ) ) return;
  if( FD_UNLIKELY( (ulong)shred->idx >= self->fec_blk_max * FD_FEC_SHRED_CNT ) ) return;
  if( FD_UNLIKELY( !shred->data.parent_off || (ulong)shred->data.parent_off > slot ) ) return;

  ulong parent_slot = slot - (ulong)shred->data.parent_off;
  if( FD_UNLIKELY( parent_slot < self->root ) ) return;

  fd_mr_t key;
  memcpy( key.mr32.uc, fec_mr->uc, sizeof(fd_mr32_t) );

  uint              fec_idx = shred->idx / FD_FEC_SHRED_CNT;
  uint              in_fec  = shred->idx - fec_idx * FD_FEC_SHRED_CNT;
  fd_repair_fec_t * fec     = fd_repair_fec_map_ele_query( self->fec_map, &key, NULL, self->fec_pool );
  if( FD_UNLIKELY( fec && (fec->slot != slot || fec->fec_idx != fec_idx) ) ) return;

  if( FD_UNLIKELY( is_duplicate ) ) {
    if( fec && fec->dup_shred_cnt < USHORT_MAX ) fec->dup_shred_cnt++;
    return;
  }

  if( fec && fec->is_notar && !fec->fec_complete ) {
    fec->data_rcvd = fd_uint_set_bit( fec->data_rcvd, (int)in_fec );
  }
  if( fec && !fec->first_ts && ts > 0L ) fec->first_ts = ts;

  /* Stamp first_shred_ts on matching By-ID blocks. */
  if( fec && ts > 0L ) {
    uint fidx = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
    for( fd_repair_blk_t * b = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
         b;
         b = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( b, NULL, self->blk_pool ) ) {
      if( b->is_by_id && b->fecs[ fec_idx ] == fidx && !b->telemetry.first_shred_ts ) {
        b->telemetry.first_shred_ts = ts;
      }
    }
  }

  fd_block_marker_t parsed_upd[1];
  fd_update_parent_t const * upd = opt_upd;
  if( !upd && has_payload && in_fec == 0U && fec_idx > 0U ) {
    ulong         psz     = 0UL;
    uchar const * payload = data_shred_payload( shred, &psz );
    if( payload && !fd_block_marker_de( parsed_upd, payload, psz ) &&
        parsed_upd->kind == FD_BLOCK_MARKER_KIND_UPDATE_PARENT ) {
      upd = &parsed_upd->update_parent;
    }
  }
  int data_complete = !!(shred->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);

  fd_repair_blk_t *       pool     = self->blk_pool;
  uint                    null_blk = blk_idx_null( self );
  uint                    null_fec = fec_idx_null( self );
  fd_repair_slot_meta_t * meta     = slot_meta_upsert( self, slot );

  if( is_leader ) {
    meta->leader      = 1;
    meta->invalidated = 0;
  }

  fd_repair_blk_t const * fin      = meta->final_blk_idx != null_blk ? fd_repair_blk_pool_ele_const( pool, meta->final_blk_idx ) : NULL;
  int                     fin_done = fin && fin->cmpl_fec_cnt && fin->buff_fec_cnt == fin->cmpl_fec_cnt;

  if( !is_leader && (meta->skipped || meta->invalidated || (fin_done && meta->eager_blk_idx == null_blk)) ) {
    goto done;
  }

  if( meta->eager_blk_idx == null_blk ) {
    fd_repair_blk_t * created = blk_insert( self, slot, &mr32_zero, 0, FD_REPAIR_ROLE_EAGER, 0, 0 );
    if( FD_UNLIKELY( !created ) ) goto done;
  }

  fd_repair_blk_t * blk = fd_repair_blk_pool_ele( pool, meta->eager_blk_idx );
  if( has_payload && !is_repair ) blk->is_catchup = 0;
  if( is_leader && !blk->is_leader ) {
    blk->is_leader                  = 1;
    blk->eager                      = 0;
    blk->is_catchup                 = 0;
    blk->dead                       = 0;
    blk->hard_dead                  = 0;
    blk->telemetry.cancelled_reason = 0;
    blk->telemetry.cancelled_ts     = 0L;
    blk_treap_remove( self, blk );
  }
  if( blk->has_dmr ) goto done;

  if( blk->parent_slot == ULONG_MAX ) blk->parent_slot = parent_slot;
  if( !blk->parent_off ) blk->parent_off = shred->data.parent_off;
  if( !blk->telemetry.first_shred_ts && ts > 0L ) blk->telemetry.first_shred_ts = ts;

  /* Resolve and validate shred-0 BlockHeader once. */
  fd_block_marker_t parsed_hdr[1];
  fd_block_header_t const * hdr = (fec_idx == 0U) ? opt_hdr : NULL;
  int no_header = 0;
  if( shred->idx == 0U && has_payload && !hdr ) {
    ulong         psz     = 0UL;
    uchar const * payload = data_shred_payload( shred, &psz );
    if( payload && !fd_block_marker_de( parsed_hdr, payload, psz ) &&
        parsed_hdr->kind == FD_BLOCK_MARKER_KIND_HEADER ) {
      hdr = &parsed_hdr->header;
    } else {
      no_header = 1;
    }
  } else if( !has_payload && fec_idx == 0U && !hdr && !blk->hdr_known ) {
    no_header = 1;
  }

  int bad_header = no_header || (hdr && !hdr_is_valid( slot, parent_slot, hdr ));

  int slot_complete = !!(shred->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
  if( !blk->is_leader ) {
    uint fec_pool_idx    = fec ? (uint)fd_repair_fec_pool_idx( self->fec_pool, fec ) : null_fec;
    int  eqvoc           = (blk->fecs[ fec_idx ] != null_fec && blk->fecs[ fec_idx ] != fec_pool_idx);
    int  parent_conflict = (bad_header && !(no_header && fd_is_start_of_window( slot ))) ||
                           (blk->parent_off != shred->data.parent_off);
    int  cmpl_conflict   = (blk->cmpl_fec_cnt != 0U && fec_idx >= blk->cmpl_fec_cnt) ||
                           (slot_complete && fec_idx + 1U < blk->rcvd_fec_cnt) ||
                           (slot_complete && blk->cmpl_fec_cnt != 0U && blk->cmpl_fec_cnt != fec_idx + 1U);

    if( FD_UNLIKELY( eqvoc ) ) {
      blk->telemetry.eqvoc_shred = 1;
      fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, ts );
      goto done;
    }
    if( FD_UNLIKELY( parent_conflict ) ) {
      int reason = bad_header ? FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER
                              : FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_PARENT_OFF_MISMATCH;
      fd_repair_slot_invalidated( self, slot, reason, ts );
      goto done;
    }
    if( FD_UNLIKELY( cmpl_conflict ) ) {
      fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_SLOT_COMPLETE_MISMATCH, ts );
      goto done;
    }
    if( hdr && !bad_header ) {
      fd_mr32_t hdr_dmr = mr32_from_hash( &hdr->parent_block_id );
      blk->hdr_known       = 1;
      blk->hdr_parent_slot = hdr->parent_slot;
      blk->hdr_parent_dmr  = hdr_dmr;
      if( blk->init_fec_cnt != 0U ) {
        if( blk->parent_slot > hdr->parent_slot ||
            (blk->parent_slot == hdr->parent_slot && mr32_eq( &blk->parent_dmr, &hdr_dmr )) ) {
          fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_UPDATE_PARENT, ts );
          goto done;
        }
      }
    }
  } else if( hdr && !bad_header ) {
    blk->hdr_known       = 1;
    blk->hdr_parent_slot = hdr->parent_slot;
    blk->hdr_parent_dmr  = mr32_from_hash( &hdr->parent_block_id );
  }

  if( hdr && !bad_header && blk->init_fec_cnt == 0U ) {
    fd_mr32_t hdr_dmr = mr32_from_hash( &hdr->parent_block_id );
    orphan_map_remove( self, blk );
    blk->parent_slot = hdr->parent_slot;
    blk->parent_dmr  = hdr_dmr;
    if( blk->parent == null_blk ) orphan_map_insert( self, blk );

    if( blk->parent == null_blk && !link_parent( self, blk ) && !blk->is_leader ) {
      ensure_eager_parent( self, parent_slot );
    }
  }

  if( blk->is_leader ) {
    uint existing_fidx = blk->fecs[ fec_idx ];
    if( existing_fidx != null_fec &&
        (!fec || existing_fidx != (uint)fd_repair_fec_pool_idx( self->fec_pool, fec )) ) {
      if( !is_leader ) goto done;
      fd_repair_fec_t const * old_fec = fd_repair_fec_pool_ele_const( self->fec_pool, existing_fidx );
      if( old_fec->fec_complete && blk->completed_fec_cnt > 0U ) blk->completed_fec_cnt--;
      if( fec_idx < blk->buff_fec_cnt ) blk->buff_fec_cnt = fec_idx;
      blk_detach_fec( self, blk, fec_idx );
    }
    if( is_leader && !slot_complete && blk->cmpl_fec_cnt != 0U && fec_idx >= blk->cmpl_fec_cnt ) {
      blk->cmpl_fec_cnt = 0U;
    }
  }

  int range_grew = (fec_idx + 1U > blk->rcvd_fec_cnt);
  if( slot_complete ) blk->cmpl_fec_cnt = fec_idx + 1U;
  if( range_grew && !is_repair ) blk->eager_ts = ts;

  if( !fec ) {
    fec = fec_acquire( self, slot, fec_idx, &key, ts );
    if( FD_UNLIKELY( !fec ) ) return;
  }

  uint fec_pool_idx = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
  if( blk->fecs[ fec_idx ] == null_fec ) {
    blk->fecs[ fec_idx ] = fec_pool_idx;
    if( fec->fec_complete ) blk->completed_fec_cnt++;
  }
  blk->rcvd_fec_cnt = fd_uint_max( blk->rcvd_fec_cnt, fec_idx + 1U );
  if( !fec->fec_complete ) {
    fec->data_rcvd = fd_uint_set_bit( fec->data_rcvd, (int)in_fec );
  }

  if( slot_complete || range_grew ) {
    fd_repair_blk_treap_insert( self, blk );
  }

done:
  if( fec ) {
    fec_apply_markers( self, fec, slot, fec_idx, shred->data.parent_off, upd, data_complete, ts );
  }
}

void
fd_repair_shred_insert( fd_repair_t *      self,
                        fd_shred_t const * shred,
                        fd_mr32_t const *  fec_mr,
                        int                is_duplicate,
                        int                is_repair,
                        long               ts ) {
  shred_insert_internal( self, shred, fec_mr, 1, 0, is_duplicate, is_repair, NULL, NULL, ts );
}

fd_repair_fec_t *
fd_repair_fec_complete( fd_repair_t *             self,
                        fd_fec_complete_t const * complete,
                        int                       is_leader,
                        int                       is_again,
                        long                      ts ) {
  if( FD_UNLIKELY( !self || !complete ) ) return NULL;
  fd_shred_t const *         last_shred     = &complete->last_shred_hdr;
  fd_mr32_t const *          fec_mr         = (fd_mr32_t const *)fd_type_pun_const( &complete->merkle_root );
  fd_block_header_t const *  block_header   = complete->is_block_header ? &complete->block_marker.block_header : NULL;
  fd_update_parent_t const * _update_parent = (!complete->is_block_header && complete->is_update_parent) ? &complete->block_marker.update_parent : NULL;
  uint                       turbine_cnt    = (uint)complete->turbine_shred_cnt;
  uint                       repair_cnt     = (uint)complete->repair_shred_cnt;
  uint                       recovered_cnt  = (uint)complete->reconstructed_shred_cnt;
  uint                       data_rcvd      = complete->data_shred_rcvd;
  uint                       parity_rcvd    = complete->parity_shred_rcvd;
  uint                       repair_rcvd    = complete->repair_data_rcvd;

  ulong slot = last_shred->slot;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;
  if( FD_UNLIKELY( (ulong)last_shred->idx >= self->fec_blk_max * FD_FEC_SHRED_CNT ) ) return NULL;
  if( FD_UNLIKELY( !last_shred->data.parent_off || (ulong)last_shred->data.parent_off > slot ) ) return NULL;
  if( FD_UNLIKELY( slot - (ulong)last_shred->data.parent_off < self->root ) ) return NULL;

  if( !is_leader && slot > self->highest_fec_complete_slot ) {
    self->highest_fec_complete_slot = slot;
  }

  /* last_shred in fd_fec_complete_t is header-only, so has_payload=0. */
  int is_repair_fec = (!is_leader && turbine_cnt == 0U);
  shred_insert_internal( self, last_shred, fec_mr, 0, is_leader, 0, is_repair_fec, block_header, _update_parent, ts );

  fd_mr_t key;
  memcpy( key.mr32.uc, fec_mr->uc, sizeof(fd_mr32_t) );
  fd_repair_fec_t * fec = fd_repair_fec_map_ele_query( self->fec_map, &key, NULL, self->fec_pool );
  if( FD_UNLIKELY( !fec ) ) return NULL;

  uint fec_k = last_shred->idx / FD_FEC_SHRED_CNT;
  if( FD_UNLIKELY( fec->slot != slot || fec->fec_idx != fec_k ) ) return NULL;

  /* Store FEC-0 BlockHeader before marking fec_complete so marker_pool
     exhaustion is non-fatal (FEC stays incomplete for retry rather than
     hard-killing a valid block as header-less). */
  if( block_header && fec_k == 0U ) {
    if( FD_UNLIKELY( !fec_set_block_header( self, fec, block_header ) ) ) {
      return NULL;
    }
  }

  /* Likewise for UpdateParent: completing without the marker would
     deliver the block on its stale parent. */
  if( _update_parent && fec_k > 0U ) {
    if( FD_UNLIKELY( !fec_set_update_parent( self, fec, _update_parent, is_leader ) ) ) {
      fec->data_rcvd = 0U;
      return NULL;
    }
  }

  int first_complete = !fec->fec_complete;
  int real_masks     = (!is_again && !is_leader);
  int backfill_masks = (!first_complete && !fec->masks_set && real_masks);

  if( first_complete ) {
    fec->fec_complete = 1;
    fec->cmpl_ts      = ts;
    fec->data_rcvd    = data_rcvd;
    fec->parity_rcvd  = parity_rcvd;
    fec->repair_rcvd  = repair_rcvd;
    fec->masks_set    = (uchar)(real_masks ? 1 : 0);
  } else if( backfill_masks ) {
    fec->data_rcvd    = data_rcvd;
    fec->parity_rcvd  = parity_rcvd;
    fec->repair_rcvd  = repair_rcvd;
    fec->masks_set    = 1;
  }

  fec->mr            = key;
  fec->data_complete = !!(last_shred->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE);
  fec->slot_complete = !!(last_shred->data.flags & FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
  fec->parent_off    = last_shred->data.parent_off;
  if( is_leader ) {
    fec->is_leader       = 1;
    fec->final_shred_src = FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_LEADER;
  } else if( first_complete || backfill_masks ) {
    if( repair_cnt > 0U && turbine_cnt == 0U ) {
      fec->final_shred_src = FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_REPAIR;
    } else if( fec->data_rcvd || fec->parity_rcvd ) {
      fec->final_shred_src = FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_TURBINE;
    }
  }

  uint fec_pool_idx = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
  uint null_fec     = fec_idx_null( self );
  uint null_blk     = blk_idx_null( self );

  if( first_complete ) {
    for( fd_repair_blk_t * b = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
         b;
         b = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( b, NULL, self->blk_pool ) ) {
      if( b->fecs[ fec_k ] == fec_pool_idx ) b->completed_fec_cnt++;
    }
  }

  fd_repair_slot_meta_t * meta  = slot_meta_upsert( self, slot );
  fd_repair_blk_t *       eager = meta->eager_blk_idx != null_blk ? fd_repair_blk_pool_ele( self->blk_pool, meta->eager_blk_idx ) : NULL;
  if( eager && turbine_cnt > 0U ) eager->is_catchup = 0;

  /* Eager DMR completion and twin merge.  dedup may release eager, so
     eager is not read after it. */
  if( eager && (!meta->invalidated || eager->is_leader) && !eager->has_dmr &&
      eager->cmpl_fec_cnt != 0U && eager->completed_fec_cnt >= eager->cmpl_fec_cnt &&
      eager->parent_slot != ULONG_MAX ) {
    int all_cmpl = 1;
    for( uint k=0U; all_cmpl && k<eager->cmpl_fec_cnt; k++ ) {
      all_cmpl = (eager->fecs[ k ] != null_fec && self->fec_pool[ eager->fecs[ k ] ].fec_complete);
    }
    if( all_cmpl ) {
      if( eager->delivered_any && !eager->is_leader &&
          eager->dead_fec_idx != UINT_MAX && eager->init_fec_cnt == 0U ) {
        /* Complete block has no UpdateParent to rescue the dead prefix
           Replay already consumed. */
        fd_repair_blk_dead( self, slot, &mr32_zero, UINT_MAX );
      } else if( eager->is_leader || eager->hdr_known || eager->init_fec_cnt != 0U ) {
        if( fd_repair_compute_dmr( self, eager, &eager->dmr ) == 0 ) {
          eager->has_dmr = 1;
          link_orphans( self, eager );
          (void)dedup( self, eager, ts );
          if( fd_repair_fec_map_ele_query( self->fec_map, &key, NULL, self->fec_pool ) != fec ) {
            return NULL;
          }
        }
      } else {
        fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER, ts );
      }
    }
  }

  uint parity_cnt = (uint)fd_uint_popcnt( parity_rcvd );
  for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
       blk;
       blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
    if( blk->fecs[ fec_k ] != fec_pool_idx ) continue;

    if( !blk_check_parent_off( self, blk, fec, ts ) ) continue;

    if( first_complete ) {
      blk->telemetry.last_cmpl_fec_idx = fec_k * FD_FEC_SHRED_CNT;
    }
    if( first_complete || backfill_masks ) {
      blk->telemetry.turbine_shred_cnt   += turbine_cnt;
      blk->telemetry.parity_shred_cnt    += parity_cnt;
      blk->telemetry.repair_shred_cnt    += repair_cnt;
      blk->telemetry.recovered_shred_cnt += recovered_cnt;
    }

    blk_progress( self, blk, ts );
  }
  return fec;
}

void
fd_repair_fec_evicted( fd_repair_t *   self,
                       ulong           slot,
                       uint            fec_set_idx,
                       fd_mr_t const * fec_mr ) {
  if( FD_UNLIKELY( !self || !fec_mr || !slot_in_window( self, slot ) ) ) return;
  if( FD_UNLIKELY( (fec_set_idx % FD_FEC_SHRED_CNT) != 0U ) ) return;
  uint k = fec_set_idx / FD_FEC_SHRED_CNT;
  if( FD_UNLIKELY( (ulong)k >= self->fec_blk_max ) ) return;

  fd_repair_fec_t * fec = fd_repair_fec_map_ele_query( self->fec_map, fec_mr, NULL, self->fec_pool );
  if( !fec || fec->fec_complete || fec->slot != slot || fec->fec_idx != k ) return;

  /* Certified Merkle roots and stored markers outlive the eviction.
     Everything else is released with its last block reference so
     evicted FECs do not pin fec_pool. */
  int  keep = fec->is_notar || fec->marker_idx != marker_idx_null( self );
  uint fidx = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
  fec->data_rcvd = 0U;
  for( fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
       blk;
       blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
    if( blk->fecs[ k ] != fidx ) continue;
    if( !keep && !(k == 0U && blk->hdr_known) ) blk_detach_fec( self, blk, k );
    fd_repair_blk_treap_insert( self, blk );
  }
}

fd_repair_fec_t *
fd_repair_fec_notarized( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr,
                         uint              fec_set_idx,
                         fd_mr_t const *   fec_mr,
                         long              ts ) {
  if( FD_UNLIKELY( !self || !blk_mr || !fec_mr ) ) return NULL;
  if( FD_UNLIKELY( !slot_in_window( self, slot ) ) ) return NULL;
  if( FD_UNLIKELY( (fec_set_idx % FD_FEC_SHRED_CNT) != 0U ) ) return NULL;
  uint fec_idx = fec_set_idx / FD_FEC_SHRED_CNT;
  if( FD_UNLIKELY( (ulong)fec_idx >= self->fec_blk_max ) ) return NULL;

  fd_repair_blk_t * blk = blk_query_dmr( self, slot, blk_mr, NULL );
  if( FD_UNLIKELY( !blk ) ) return NULL;
  if( FD_UNLIKELY( blk->cmpl_fec_cnt != 0U && fec_idx >= blk->cmpl_fec_cnt ) ) return NULL;

  blk->telemetry.fec_root_res_cnt++;
  if( !blk->telemetry.first_meta_res_ts && ts > 0L ) {
    blk->telemetry.first_meta_res_ts = ts;
  }

  uint null_fec = fec_idx_null( self );
  if( blk->fecs[ fec_idx ] != null_fec ) return NULL;

  /* Cancel positional eager block if its FEC at fec_idx has a
     conflicting Merkle root. */
  fd_repair_blk_t * eager = fd_repair_blk_query_eager( self, slot );
  if( eager && !eager->is_leader && eager->fecs[ fec_idx ] != null_fec ) {
    fd_repair_fec_t const * efec = fd_repair_fec_pool_ele_const( self->fec_pool, eager->fecs[ fec_idx ] );
    if( !mr20_eq( &efec->mr.mr20, &fec_mr->mr20 ) ) {
      eager->telemetry.eqvoc_shred = 1;
      fd_repair_slot_invalidated( self, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, ts );
    }
  }

  fd_repair_fec_t * fec = fd_repair_fec_map_ele_query( self->fec_map, fec_mr, NULL, self->fec_pool );
  if( FD_UNLIKELY( fec && (fec->slot != slot || fec->fec_idx != fec_idx) ) ) return NULL;

  if( !fec ) {
    fec = fec_acquire( self, slot, fec_idx, fec_mr, 0L );
    if( FD_UNLIKELY( !fec ) ) return NULL;
  }

  fec->is_notar        = 1;
  blk->fecs[ fec_idx ] = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
  if( fec->first_ts && (!blk->telemetry.first_shred_ts || fec->first_ts < blk->telemetry.first_shred_ts) ) {
    blk->telemetry.first_shred_ts = fec->first_ts;
  }

  if( fec->is_update_parent ) update_parent( self, slot, fec_idx, ts );
  if( fec->data_complete )    update_parent( self, slot, fec_idx + 1U, ts );
  if( blk->hard_dead ) return fec;

  if( !fec->fec_complete ) return fec;

  blk->completed_fec_cnt++;
  if( !blk_check_parent_off( self, blk, fec, ts ) ) return fec;

  blk_progress( self, blk, ts );
  return fec;
}

void
fd_repair_root_advanced( fd_repair_t *     self,
                         ulong             slot,
                         fd_mr32_t const * blk_mr ) {
  if( FD_UNLIKELY( !self || !blk_mr || slot == ULONG_MAX ) ) return;

  if( self->root == ULONG_MAX ) {
    fd_repair_init( self, slot, blk_mr, 1 );
    return;
  }

  if( slot < self->root ) return;

  /* Replay initial_block_id update for legacy snapshot root without
     block ID. */
  if( slot == self->root ) {
    if( !self->snap_has_block_id && slot == self->snap_slot ) {
      self->root_dmr = *blk_mr;
      if( self->root_blk ) self->root_blk->dmr = *blk_mr;
    }
    return;
  }

  fd_repair_slot_meta_t const * meta     = fd_repair_slot_meta_query( self, slot );
  uint                          null_blk = blk_idx_null( self );
  if( meta && meta->final_blk_idx != null_blk ) {
    fd_repair_blk_t const * existing_final = fd_repair_blk_pool_ele_const( self->blk_pool, meta->final_blk_idx );
    FD_CHECK_CRIT( mr32_eq( &existing_final->dmr, blk_mr ), "consensus safety violation" );
  }

  /* Detach the surviving new_root_blk and its subtree first so pruning
     [old_root, slot] recursively tears down all dead-fork subtrees above
     new_root without touching new_root's own descendants. */
  fd_repair_blk_t * new_root_blk = blk_query_dmr( self, slot, blk_mr, NULL );
  if( new_root_blk ) {
    lcrs_unlink( self, new_root_blk );
    orphan_map_remove( self, new_root_blk );
    deliver_q_remove( self, new_root_blk );
    blk_treap_remove( self, new_root_blk );
  }

  self->root_blk = NULL;

  /* Bound scan to [old_root, min(slot, old_root + slot_max)): no block
     can exist at >= old_root + slot_max, so a large root jump remains
     O(slot_max). */
  ulong old_root = self->root;
  ulong max_held = (old_root <= ULONG_MAX - self->slot_max) ? (old_root + self->slot_max) : ULONG_MAX;
  ulong scan_end = fd_ulong_min( slot, max_held );

  for( ulong s = old_root; s <= scan_end; s++ ) {
    for(;;) {
      fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &s, NULL, self->blk_pool );
      while( blk && blk == new_root_blk ) {
        blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool );
      }
      if( !blk ) break;
      prune( self, blk );
    }

    if( s < slot ) {
      fd_repair_slot_meta_t * smeta = &self->slot_meta[ s % self->slot_max ];
      if( smeta->slot == s ) smeta->slot = ULONG_MAX;
    }
    if( s == ULONG_MAX ) break;
  }

  if( new_root_blk ) {
    report_push( self, new_root_blk );
    blk_release_fecs( self, new_root_blk );
    new_root_blk->role            = FD_REPAIR_ROLE_FINAL;
    new_root_blk->is_finalized    = 1;
    new_root_blk->delivered_all   = 1;
    new_root_blk->final_delivered = 1;
    new_root_blk->eager           = 0;
  }

  self->root     = slot;
  self->root_dmr = *blk_mr;

  fd_repair_slot_meta_t * rmeta = slot_meta_upsert( self, slot );
  rmeta->eager_blk_idx = null_blk;
  rmeta->final_blk_idx = null_blk;

  if( new_root_blk ) {
    self->root_blk       = new_root_blk;
    rmeta->final_blk_idx = (uint)fd_repair_blk_pool_idx( self->blk_pool, new_root_blk );
  } else {
    self->root_blk = init_root_blk( self, slot, blk_mr );
  }

  link_orphans( self, self->root_blk );
  cascade( self, self->root_blk );
  if( self->catchup_slot < slot ) self->catchup_slot = slot;
}

void
fd_repair_slot_invalidated( fd_repair_t * self,
                            ulong         slot,
                            int           reason,
                            long          ts ) {
  if( FD_UNLIKELY( !self || !slot_in_window( self, slot ) ) ) return;

  fd_repair_slot_meta_t * meta  = slot_meta_upsert( self, slot );
  fd_repair_blk_t *       eager = fd_repair_blk_query_eager( self, slot );
  if( eager && eager->is_leader ) return;

  int first = !meta->invalidated;
  meta->invalidated = 1;

  if( eager ) {
    if( reason == FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH ) {
      eager->telemetry.eqvoc_shred = 1;
    }
    mark_blk_cancelled( eager, reason, ts );
    eager->eager = 0;
    if( !eager->is_by_id && eager->role == FD_REPAIR_ROLE_EAGER ) {
      blk_treap_remove( self, eager );
    }
    if( !eager->has_dmr ) {
      deliver_q_remove( self, eager );
    }
  }

  if( first ) {
    wake_slot_peers( self, slot, eager );
  }
}

void
fd_repair_slot_skipped( fd_repair_t * self,
                        ulong         slot ) {
  if( FD_UNLIKELY( !self || !slot_in_window( self, slot ) ) ) return;

  fd_repair_slot_meta_t * meta = slot_meta_upsert( self, slot );
  meta->skipped = 1;

  for(;;) {
    fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( self->blk_map, &slot, NULL, self->blk_pool );
    if( !blk ) break;
    prune( self, blk );
  }
}

int
fd_repair_deliver_pop( fd_repair_t *         self,
                       fd_repair_out_fec_t * out_fec,
                       fd_repair_blk_t **    opt_out_blk,
                       int *                 opt_out_need_rserve ) {
  if( opt_out_blk )         *opt_out_blk         = NULL;
  if( opt_out_need_rserve ) *opt_out_need_rserve = 0;
  if( FD_UNLIKELY( !self || !out_fec ) ) return 0;

  uint null_fec = fec_idx_null( self );

  while( !fd_repair_deliver_dlist_is_empty( self->deliver_q, self->blk_pool ) ) {
    fd_repair_blk_t * blk = fd_repair_deliver_dlist_ele_peek_head( self->deliver_q, self->blk_pool );

    if( !blk_check_deliverable( self, blk, NULL ) ) {
      deliver_q_remove( self, blk );
      continue;
    }

    if( FD_UNLIKELY( self->reconsume && !(blk->is_leader && !blk->reconsuming) ) ) {
      if( reconsume_ancestry( self, blk ) ) continue;
    }

    uint k                = 0U;
    int  slot_complete    = 0;
    int  is_final_redeliv = 0;

    if( blk->delivered_all && blk->is_finalized && !blk->final_delivered ) {
      k                = blk->cmpl_fec_cnt - 1U;
      slot_complete    = 1;
      is_final_redeliv = 1;
    } else if( blk->is_leader && !blk->reconsuming && blk->cons_fec_cnt >= blk->buff_fec_cnt ) {
      int found = 0;
      for( ulong j=0UL; j<self->fec_blk_max; j++ ) {
        if( blk->fecs[ j ] == null_fec ) continue;
        fd_repair_fec_t const * f = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ j ] );
        if( f->fec_complete && !f->slot_complete ) {
          k     = (uint)j;
          found = 1;
          break;
        }
      }
      if( !found ) {
        deliver_q_remove( self, blk );
        continue;
      }
      slot_complete           = 0;
      blk->leader_first_deliv = 1;
    } else {
      k = blk->cons_fec_cnt;
      if( blk->fecs[ k ] == null_fec ) {
        deliver_q_remove( self, blk );
        continue;
      }
      slot_complete     = (blk->cmpl_fec_cnt != 0U && k + 1U == blk->cmpl_fec_cnt);
      blk->cons_fec_cnt = k + 1U;
      if( blk->is_leader ) blk->leader_first_deliv = 1;
    }

    fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ k ] );
    memset( out_fec, 0, sizeof(fd_repair_out_fec_t) );
    out_fec->slot        = blk->slot;
    out_fec->fec_set_idx = k * FD_FEC_SHRED_CNT;
    memcpy( out_fec->mr.uc, fec->mr.mr32.uc, sizeof(fd_hash_t) );
    if( blk->has_dmr ) {
      out_fec->block_id = hash_from_mr32( &blk->dmr );
    }
    out_fec->parent_slot = blk->parent_slot;
    if( !self->snap_has_block_id && self->root == self->snap_slot && blk->parent_slot == self->snap_slot ) {
      out_fec->parent_block_id = hash_from_mr32( &self->root_dmr );
    } else {
      out_fec->parent_block_id = hash_from_mr32( &blk->parent_dmr );
    }
    out_fec->update_parent_fec_idx     = blk->init_fec_cnt * FD_FEC_SHRED_CNT;
    out_fec->slot_complete             = (uchar)(slot_complete ? 1 : 0);
    out_fec->data_complete             = fec->data_complete;
    out_fec->is_leader                 = (uchar)((!blk->reconsuming && (blk->is_leader || fec->is_leader)) ? 1 : 0);
    out_fec->is_known                  = blk->is_by_id;
    out_fec->is_finalized              = (uchar)((slot_complete && blk->is_finalized) ? 1 : 0);
    out_fec->votor_repaired            = blk->is_by_id;
    out_fec->fec_completed_ts_nanos    = fec->cmpl_ts;
    out_fec->highest_fec_complete_slot = self->highest_fec_complete_slot;

    blk->delivered_any = 1;
    if( is_final_redeliv ) {
      blk->final_delivered = 1;
    }
    if( slot_complete ) {
      blk->delivered_all = 1;
      blk->reconsuming   = 0;
      if( blk->is_finalized ) blk->final_delivered = 1;
      if( !blk->rserve_sent && blk->has_dmr && blk->parent_slot != ULONG_MAX &&
          blk->cmpl_fec_cnt >= 1U && blk->cmpl_fec_cnt <= FD_FEC_BLK_MAX ) {
        blk->rserve_sent = 1;
        if( opt_out_need_rserve ) *opt_out_need_rserve = 1;
      }
    }

    if( !blk_check_deliverable( self, blk, NULL ) ) {
      deliver_q_remove( self, blk );
    }
    if( slot_complete ) {
      cascade( self, blk );
    }

    if( opt_out_blk ) *opt_out_blk = blk;
    return 1;
  }

  return 0;
}

ulong
fd_repair_fill_rserve_blk( fd_repair_t const *     self,
                           fd_repair_blk_t const * blk,
                           fd_repair_out_blk_t *   out_blk ) {
  if( FD_UNLIKELY( !self || !blk || !out_blk ) ) return 0UL;
  if( FD_UNLIKELY( !blk->has_dmr || blk->parent_slot == ULONG_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !blk->cmpl_fec_cnt || blk->cmpl_fec_cnt > FD_FEC_BLK_MAX ) ) return 0UL;
  if( FD_UNLIKELY( blk->buff_fec_cnt < blk->cmpl_fec_cnt ) ) return 0UL;

  uint null_fec = fec_idx_null( self );
  out_blk->slot            = blk->slot;
  out_blk->block_id        = hash_from_mr32( &blk->dmr );
  out_blk->parent_slot     = blk->parent_slot;
  out_blk->parent_block_id = hash_from_mr32( &blk->parent_dmr );
  out_blk->fec_set_cnt     = blk->cmpl_fec_cnt;

  for( uint k=0U; k<blk->cmpl_fec_cnt; k++ ) {
    if( FD_UNLIKELY( blk->fecs[ k ] == null_fec ) ) return 0UL;
    fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( self->fec_pool, blk->fecs[ k ] );
    memcpy( out_blk->merkle_roots[ k ], fec->mr.mr20.uc, FD_SHRED_MERKLE_NODE_SZ );
  }

  return offsetof( fd_repair_out_blk_t, merkle_roots ) +
         (ulong)blk->cmpl_fec_cnt * FD_SHRED_MERKLE_NODE_SZ;
}
