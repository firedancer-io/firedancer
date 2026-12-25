#define _GNU_SOURCE /* MAP_ANONYMOUS */
#include "fd_repair.h"
#include "fd_repair_serde.h"
#include "fd_rserve.h"
#include "../../flamenco/alpenglow/fd_block_marker_serde.h"
#include "../../util/rng/fd_rng.h"

#include <sys/mman.h>
#include <unistd.h>

#define TEST_SLOT_MAX (16UL)
#define TEST_FEC_MAX  (512UL)
#define TEST_BLK_FECS (16UL)

static uchar test_mem    [ 64UL << 20 ] __attribute__((aligned(128UL)));
static uchar scratch_mem [ 64UL << 20 ] __attribute__((aligned(128UL)));
static uchar blockdb_mem [ 16UL << 20 ] __attribute__((aligned(128UL)));

static fd_mr32_t const mr32_null = { { 0 } };

static fd_mr32_t
mk_mr32( ulong tag,
         ulong idx ) {
  fd_mr32_t h;
  ulong w[ 4 ] = {
    tag ^ 0x9e3779b97f4a7c15UL,
    idx ^ 0xbf58476d1ce4e5b9UL,
    (tag * 31UL + idx) ^ 0x94d049bb133111ebUL,
    (tag ^ (idx << 7)) + 1UL
  };
  memcpy( h.uc, w, sizeof(h.uc) );
  return h;
}

static fd_hash_t
hash_of( fd_mr32_t const * m ) {
  fd_hash_t h;
  memcpy( h.uc, m->uc, sizeof(fd_hash_t) );
  return h;
}

typedef struct {
  ulong cnt;
  ulong last_slot;
  uchar last_reason;
  uchar last_eqvoc;
  uint  last_turbine_cnt;
  uint  last_parity_cnt;
  uint  last_repair_cnt;
  uint  last_recovered_cnt;
} report_spy_t;

static fd_repair_report_t test_report_buf;

static void
drain_reports( fd_repair_t *  self,
               report_spy_t * spy ) {
  while( fd_repair_report_pop( self, &test_report_buf ) ) {
    if( !spy ) continue;
    spy->cnt++;
    spy->last_slot          = test_report_buf.slot;
    spy->last_reason        = test_report_buf.telemetry.cancelled_reason;
    spy->last_eqvoc         = test_report_buf.telemetry.eqvoc_shred;
    spy->last_turbine_cnt   = test_report_buf.telemetry.turbine_shred_cnt;
    spy->last_parity_cnt    = test_report_buf.telemetry.parity_shred_cnt;
    spy->last_repair_cnt    = test_report_buf.telemetry.repair_shred_cnt;
    spy->last_recovered_cnt = test_report_buf.telemetry.recovered_shred_cnt;
  }
}

/* Comprehensive structural invariant verifier across pools, maps, LCRS
   tree, role treaps, intrusive deliver_q, and zero-leak FEC refcounts. */

static void
check_invariants( fd_repair_t const * self ) {
  FD_TEST( fd_repair_blk_pool_used( self->blk_pool ) + fd_repair_blk_pool_free( self->blk_pool ) == self->blk_max );
  FD_TEST( fd_repair_fec_pool_used( self->fec_pool ) + fd_repair_fec_pool_free( self->fec_pool ) == self->fec_max );
  FD_TEST( fd_repair_marker_pool_used( self->marker_pool ) + fd_repair_marker_pool_free( self->marker_pool ) ==
           fd_repair_marker_pool_max( self->marker_pool ) );
  FD_TEST( self->report_head < FD_REPAIR_REPORT_MAX );
  FD_TEST( self->report_cnt <= FD_REPAIR_REPORT_MAX );

  uint null_blk    = (uint)fd_repair_blk_pool_idx_null( self->blk_pool );
  uint null_fec    = (uint)fd_repair_fec_pool_idx_null( self->fec_pool );
  uint null_marker = (uint)fd_repair_marker_pool_idx_null( self->marker_pool );

  if( self->root == ULONG_MAX ) {
    FD_TEST( self->root_blk == NULL );
    FD_TEST( fd_repair_blk_pool_used( self->blk_pool ) == 0UL );
    FD_TEST( fd_repair_fec_pool_used( self->fec_pool ) == 0UL );
    FD_TEST( fd_repair_marker_pool_used( self->marker_pool ) == 0UL );
    FD_TEST( fd_repair_treap_pending_cnt( self ) == 0UL );
    FD_TEST( !fd_repair_has_deliverable( self ) );
    FD_TEST( self->report_cnt == 0UL );
    return;
  }

  FD_TEST( self->root_blk != NULL );
  FD_TEST( self->root_blk->slot == self->root );
  FD_TEST( self->root_blk->parent == null_blk );
  FD_TEST( !self->root_blk->in_orphan_map );
  FD_TEST( !self->root_blk->in_treap );
  FD_TEST( !self->root_blk->in_deliver_q );

  /* Verify blk_map membership and per-slot invariants. */
  ulong map_blk_cnt = 0UL;
  for( ulong off=0UL; off<self->slot_max; off++ ) {
    if( self->root > ULONG_MAX - off ) break;
    ulong s         = self->root + off;
    uint  by_id_cnt = 0U;
    uint  eager_cnt = 0U;
    for( fd_repair_blk_t const * blk = fd_repair_blk_map_ele_query_const( self->blk_map, &s, NULL, self->blk_pool );
         blk;
         blk = fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
      map_blk_cnt++;
      FD_TEST( blk->slot == s );
      FD_TEST( blk->gen != 0U );
      FD_TEST( blk->role < FD_REPAIR_ROLE_CNT );
      if( s == self->root ) {
        FD_TEST( blk == self->root_blk );
      } else if( blk->is_by_id ) {
        FD_TEST( blk->has_dmr );
        by_id_cnt++;
      } else {
        eager_cnt++;
        fd_repair_slot_meta_t const * meta = fd_repair_slot_meta_query( self, s );
        FD_TEST( meta && meta->eager_blk_idx == fd_repair_blk_pool_idx( self->blk_pool, blk ) );
      }

      /* LCRS parent <-> child reciprocity. */
      uint bidx = (uint)fd_repair_blk_pool_idx( self->blk_pool, blk );
      if( blk->parent != null_blk ) {
        FD_TEST( !blk->in_orphan_map );
        fd_repair_blk_t const * p     = fd_repair_blk_pool_ele_const( self->blk_pool, blk->parent );
        uint                    found = 0U;
        for( uint c = p->child; c != null_blk; c = self->blk_pool[ c ].sibling ) {
          if( c == bidx ) found++;
        }
        FD_TEST( found == 1U );
      }

      /* LCRS child -> parent reciprocity + cycle-freedom. */
      ulong child_hops = 0UL;
      for( uint c = blk->child; c != null_blk; c = self->blk_pool[ c ].sibling ) {
        FD_TEST( child_hops++ < self->blk_max );
        FD_TEST( self->blk_pool[ c ].parent == bidx );
      }

      /* Ancestry walk has no cycles. */
      ulong anc_hops = 0UL;
      for( uint p = blk->parent; p != null_blk; p = self->blk_pool[ p ].parent ) {
        FD_TEST( anc_hops++ < self->blk_max );
      }

      /* FEC attachment consistency. */
      uint cmpl_cnt = 0U;
      for( ulong k=0UL; k<self->fec_blk_max; k++ ) {
        uint fidx = blk->fecs[ k ];
        if( fidx == null_fec ) continue;
        fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( self->fec_pool, fidx );
        FD_TEST( fd_repair_fec_map_ele_query_const( self->fec_map, &fec->mr, NULL, self->fec_pool ) == fec );
        FD_TEST( fec->slot == blk->slot );
        FD_TEST( fec->fec_idx == (uint)k );
        if( fec->fec_complete ) cmpl_cnt++;
      }
      if( blk != self->root_blk ) {
        FD_TEST( blk->completed_fec_cnt == cmpl_cnt );
      }
    }
    if( s > self->root ) {
      FD_TEST( by_id_cnt <= FD_VOTOR_EQVOC_MAX );
      FD_TEST( eager_cnt <= 1U );
    }
  }
  FD_TEST( map_blk_cnt == fd_repair_blk_pool_used( self->blk_pool ) );

  /* Verify slot_meta pointers name live blocks in that slot. */
  for( ulong i=0UL; i<self->slot_max; i++ ) {
    fd_repair_slot_meta_t const * meta = &self->slot_meta[ i ];
    if( meta->slot == ULONG_MAX ) continue;
    FD_TEST( (meta->slot % self->slot_max) == i );
    if( meta->eager_blk_idx != null_blk ) {
      fd_repair_blk_t const * eb = fd_repair_blk_pool_ele_const( self->blk_pool, meta->eager_blk_idx );
      FD_TEST( eb->slot == meta->slot && !eb->is_by_id );
    }
    if( meta->final_blk_idx != null_blk ) {
      fd_repair_blk_t const * fb = fd_repair_blk_pool_ele_const( self->blk_pool, meta->final_blk_idx );
      FD_TEST( fb->slot == meta->slot && fb->is_finalized );
    }
  }

  /* Verify orphan_map 1-to-1 correspondence. */
  FD_TEST( !fd_repair_blk_orphan_map_verify( self->orphan_map, self->blk_max, self->blk_pool ) );
  ulong orphan_flag_cnt = 0UL;
  for( ulong off=0UL; off<self->slot_max; off++ ) {
    if( self->root > ULONG_MAX - off ) break;
    ulong s = self->root + off;
    for( fd_repair_blk_t const * blk = fd_repair_blk_map_ele_query_const( self->blk_map, &s, NULL, self->blk_pool );
         blk;
         blk = fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
      if( !blk->in_orphan_map ) continue;
      orphan_flag_cnt++;
      FD_TEST( blk != self->root_blk && blk->parent == null_blk && blk->parent_slot != ULONG_MAX );
      int found = 0;
      for( fd_repair_blk_t const * o = fd_repair_blk_orphan_map_ele_query_const( self->orphan_map, &blk->parent_dmr, NULL, self->blk_pool );
           o;
           o = fd_repair_blk_orphan_map_ele_next_const( o, NULL, self->blk_pool ) ) {
        if( o == blk ) found++;
      }
      FD_TEST( found == 1 );
    }
  }
  ulong orphan_ele_cnt = 0UL;
  for( fd_repair_blk_orphan_map_iter_t it = fd_repair_blk_orphan_map_iter_init( self->orphan_map, self->blk_pool );
       !fd_repair_blk_orphan_map_iter_done( it, self->orphan_map, self->blk_pool );
       it = fd_repair_blk_orphan_map_iter_next( it, self->orphan_map, self->blk_pool ) ) {
    fd_repair_blk_t const * ob = fd_repair_blk_orphan_map_iter_ele_const( it, self->orphan_map, self->blk_pool );
    FD_TEST( ob->in_orphan_map );
    orphan_ele_cnt++;
  }
  FD_TEST( orphan_ele_cnt == orphan_flag_cnt );

  /* Verify role treaps 1-to-1 correspondence and ordering. */
  ulong treap_sum = 0UL;
  for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
    FD_TEST( !fd_repair_treap_verify( self->treaps[ r ], self->blk_pool ) );
    ulong rcnt = 0UL;
    fd_repair_blk_t const * prev = NULL;
    for( fd_repair_treap_fwd_iter_t it = fd_repair_treap_fwd_iter_init( self->treaps[ r ], self->blk_pool );
         !fd_repair_treap_fwd_iter_done( it );
         it = fd_repair_treap_fwd_iter_next( it, self->blk_pool ) ) {
      fd_repair_blk_t const * b = fd_repair_treap_fwd_iter_ele_const( it, self->blk_pool );
      FD_TEST( b->in_treap && b->role == r );
      if( prev ) {
        FD_TEST( prev->slot < b->slot || (prev->slot == b->slot && prev < b) );
      }
      prev = b;
      rcnt++;
    }
    FD_TEST( rcnt == fd_repair_treap_ele_cnt( self->treaps[ r ] ) );
    treap_sum += rcnt;
  }
  FD_TEST( treap_sum == fd_repair_treap_pending_cnt( self ) );

  ulong in_treap_flags = 0UL;
  ulong in_deliv_flags = 0UL;
  for( ulong off=0UL; off<self->slot_max; off++ ) {
    if( self->root > ULONG_MAX - off ) break;
    ulong s = self->root + off;
    for( fd_repair_blk_t const * blk = fd_repair_blk_map_ele_query_const( self->blk_map, &s, NULL, self->blk_pool );
         blk;
         blk = fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
      if( blk->in_treap )     in_treap_flags++;
      if( blk->in_deliver_q ) in_deliv_flags++;
    }
  }
  FD_TEST( in_treap_flags == treap_sum );

  /* Verify intrusive deliver_q 1-to-1 correspondence. */
  ulong dq_cnt = 0UL;
  for( fd_repair_deliver_dlist_iter_t it = fd_repair_deliver_dlist_iter_fwd_init( self->deliver_q, self->blk_pool );
       !fd_repair_deliver_dlist_iter_done( it, self->deliver_q, self->blk_pool );
       it = fd_repair_deliver_dlist_iter_fwd_next( it, self->deliver_q, self->blk_pool ) ) {
    FD_TEST( dq_cnt < self->blk_max );
    fd_repair_blk_t const * b = fd_repair_deliver_dlist_iter_ele_const( it, self->deliver_q, self->blk_pool );
    FD_TEST( b->in_deliver_q );
    FD_TEST( b != self->root_blk );
    FD_TEST( b->slot > self->root && (b->slot - self->root) < self->slot_max );
    dq_cnt++;
  }
  FD_TEST( dq_cnt == in_deliv_flags );
  FD_TEST( fd_repair_has_deliverable( self ) == (dq_cnt > 0UL ? 1 : 0) );

  /* Verify zero leaked FECs and markers: every FEC in fec_map is referenced
     by >=1 live block, and every acquired marker is owned by exactly one FEC. */
  FD_TEST( !fd_repair_blk_map_verify( self->blk_map, self->blk_max, self->blk_pool ) );
  FD_TEST( !fd_repair_fec_map_verify( self->fec_map, self->fec_max, self->fec_pool ) );
  ulong fec_map_cnt    = 0UL;
  ulong marker_ref_cnt = 0UL;
  for( fd_repair_fec_map_iter_t it = fd_repair_fec_map_iter_init( self->fec_map, self->fec_pool );
       !fd_repair_fec_map_iter_done( it, self->fec_map, self->fec_pool );
       it = fd_repair_fec_map_iter_next( it, self->fec_map, self->fec_pool ) ) {
    fec_map_cnt++;
    fd_repair_fec_t const * fec  = fd_repair_fec_map_iter_ele_const( it, self->fec_map, self->fec_pool );
    uint                    fidx = (uint)fd_repair_fec_pool_idx( self->fec_pool, fec );
    int                     ref  = 0;
    for( fd_repair_blk_t const * blk = fd_repair_blk_map_ele_query_const( self->blk_map, &fec->slot, NULL, self->blk_pool );
         blk && !ref;
         blk = fd_repair_blk_map_ele_next_const( blk, NULL, self->blk_pool ) ) {
      ref = (blk->fecs[ fec->fec_idx ] == fidx);
    }
    FD_TEST( ref );
    FD_TEST( !(fec->is_block_header && fec->is_update_parent) );
    if( fec->is_block_header || (fec->is_update_parent && fd_is_start_of_window( fec->slot )) ) {
      FD_TEST( fec->marker_idx != null_marker );
      FD_TEST( (ulong)fec->marker_idx < fd_repair_marker_pool_max( self->marker_pool ) );
      marker_ref_cnt++;
    } else {
      FD_TEST( fec->marker_idx == null_marker );
    }
  }
  FD_TEST( fec_map_cnt == fd_repair_fec_pool_used( self->fec_pool ) );
  FD_TEST( marker_ref_cnt == fd_repair_marker_pool_used( self->marker_pool ) );
}

/* Shred and FEC construction helpers. */

static void
insert_shred_hdr( fd_repair_t *     self,
                  ulong             slot,
                  ulong             parent_slot,
                  ulong             hdr_parent_slot,
                  fd_mr32_t const * hdr_parent_dmr,
                  fd_mr32_t const * fec_mr,
                  int               slot_complete,
                  long              ts ) {
  uchar buf[ FD_SHRED_MIN_SZ ] __attribute__((aligned(8UL)));
  memset( buf, 0, sizeof(buf) );

  fd_block_marker_t marker[1];
  memset( marker, 0, sizeof(marker) );
  marker->kind                   = FD_BLOCK_MARKER_KIND_HEADER;
  marker->header.parent_slot     = hdr_parent_slot;
  marker->header.parent_block_id = hash_of( hdr_parent_dmr );

  uchar ser[ FD_BLOCK_MARKER_SER_MAX ];
  ulong sz = fd_block_marker_ser( marker, ser );
  memcpy( buf + FD_SHRED_DATA_HEADER_SZ, ser, sz );

  fd_shred_t * shred     = (fd_shred_t *)buf;
  shred->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  shred->slot            = slot;
  shred->idx             = 0U;
  shred->fec_set_idx     = 0U;
  shred->data.parent_off = (ushort)(slot - parent_slot);
  shred->data.flags      = (uchar)(slot_complete ? (FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE) : 0);
  shred->data.size       = (ushort)(FD_SHRED_DATA_HEADER_SZ + sz);
  fd_repair_shred_insert( self, shred, fec_mr, 0, 0, ts );
}

static void
insert_shred_hdr_repair( fd_repair_t *     self,
                         ulong             slot,
                         ulong             parent_slot,
                         ulong             hdr_parent_slot,
                         fd_mr32_t const * hdr_parent_dmr,
                         fd_mr32_t const * fec_mr,
                         int               slot_complete,
                         long              ts ) {
  uchar buf[ FD_SHRED_MIN_SZ ] __attribute__((aligned(8UL)));
  memset( buf, 0, sizeof(buf) );

  fd_block_marker_t marker[1];
  memset( marker, 0, sizeof(marker) );
  marker->kind                   = FD_BLOCK_MARKER_KIND_HEADER;
  marker->header.parent_slot     = hdr_parent_slot;
  marker->header.parent_block_id = hash_of( hdr_parent_dmr );

  uchar ser[ FD_BLOCK_MARKER_SER_MAX ];
  ulong sz = fd_block_marker_ser( marker, ser );
  memcpy( buf + FD_SHRED_DATA_HEADER_SZ, ser, sz );

  fd_shred_t * shred     = (fd_shred_t *)buf;
  shred->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  shred->slot            = slot;
  shred->idx             = 0U;
  shred->fec_set_idx     = 0U;
  shred->data.parent_off = (ushort)(slot - parent_slot);
  shred->data.flags      = (uchar)(slot_complete ? (FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE) : 0);
  shred->data.size       = (ushort)(FD_SHRED_DATA_HEADER_SZ + sz);
  fd_repair_shred_insert( self, shred, fec_mr, 0, 1, ts );
}

static void
insert_shred_up( fd_repair_t *     self,
                 ulong             slot,
                 ulong             parent_slot,
                 uint              fec_k,
                 int               is_up,
                 ulong             up_slot,
                 fd_mr32_t const * up_dmr,
                 fd_mr32_t const * fec_mr,
                 long              ts ) {
  uchar buf[ FD_SHRED_MIN_SZ ] __attribute__((aligned(8UL)));
  memset( buf, 0, sizeof(buf) );
  uchar * ser = buf + FD_SHRED_DATA_HEADER_SZ;
  ulong   off = 0UL;

  if( is_up ) {
    ulong  z0  = 0UL;
    ushort cnt = 1U;
    ushort usz = (ushort)FD_UPDATE_PARENT_SER_SZ;
    memcpy( ser + off, &z0, sizeof(ulong) );
    off += sizeof(ulong);
    memcpy( ser + off, &cnt, sizeof(ushort) );
    off += sizeof(ushort);
    ser[ off ] = (uchar)FD_BLOCK_MARKER_KIND_UPDATE_PARENT;
    off += sizeof(uchar);
    memcpy( ser + off, &usz, sizeof(ushort) );
    off += sizeof(ushort);
    ser[ off ] = (uchar)1U;
    off += sizeof(uchar);
    memcpy( ser + off, &up_slot, sizeof(ulong) );
    off += sizeof(ulong);
    memcpy( ser + off, up_dmr->uc, sizeof(fd_mr32_t) );
    off += sizeof(fd_mr32_t);
  } else {
    ulong ecnt = 1UL;
    memcpy( ser, &ecnt, sizeof(ulong) );
    off += sizeof(ulong);
  }

  fd_shred_t * shred     = (fd_shred_t *)buf;
  shred->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  shred->slot            = slot;
  shred->idx             = fec_k * FD_FEC_SHRED_CNT;
  shred->fec_set_idx     = fec_k * FD_FEC_SHRED_CNT;
  shred->data.parent_off = (ushort)(slot - parent_slot);
  shred->data.size       = (ushort)(FD_SHRED_DATA_HEADER_SZ + off);
  fd_repair_shred_insert( self, shred, fec_mr, 0, 0, ts );
}

static void
insert_shred_data( fd_repair_t *     self,
                   ulong             slot,
                   ulong             parent_slot,
                   uint              fec_k,
                   uint              in_fec,
                   int               data_complete,
                   int               slot_complete,
                   fd_mr32_t const * fec_mr,
                   int               is_dup,
                   long              ts ) {
  uchar buf[ FD_SHRED_MIN_SZ ] __attribute__((aligned(8UL)));
  memset( buf, 0, sizeof(buf) );
  ulong ecnt = 1UL;
  memcpy( buf + FD_SHRED_DATA_HEADER_SZ, &ecnt, sizeof(ulong) );

  fd_shred_t * shred     = (fd_shred_t *)buf;
  shred->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  shred->slot            = slot;
  shred->idx             = fec_k * FD_FEC_SHRED_CNT + in_fec;
  shred->fec_set_idx     = fec_k * FD_FEC_SHRED_CNT;
  shred->data.parent_off = (ushort)(slot - parent_slot);
  shred->data.flags      = (uchar)((data_complete ? FD_SHRED_DATA_FLAG_DATA_COMPLETE : 0) |
                                   (slot_complete ? FD_SHRED_DATA_FLAG_SLOT_COMPLETE : 0));
  shred->data.size       = (ushort)(FD_SHRED_DATA_HEADER_SZ + sizeof(ulong));
  fd_repair_shred_insert( self, shred, fec_mr, is_dup, 0, ts );
}

static fd_repair_fec_t *
complete_fec( fd_repair_t *              self,
              ulong                      slot,
              ulong                      parent_slot,
              uint                       fec_k,
              int                        data_complete,
              int                        slot_complete,
              fd_mr32_t const *          fec_mr,
              fd_block_header_t const *  opt_hdr,
              fd_update_parent_t const * opt_upd,
              int                        is_leader,
              int                        is_again,
              long                       ts ) {
  fd_fec_complete_t complete[1];
  memset( complete, 0, sizeof(complete) );
  memcpy( complete->merkle_root.uc, fec_mr->uc, sizeof(fd_mr32_t) );
  fd_shred_t * hdr     = &complete->last_shred_hdr;
  hdr->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  hdr->slot            = slot;
  hdr->idx             = fec_k * FD_FEC_SHRED_CNT + FD_FEC_SHRED_CNT - 1U;
  hdr->fec_set_idx     = fec_k * FD_FEC_SHRED_CNT;
  hdr->data.parent_off = (ushort)(slot - parent_slot);
  hdr->data.flags      = (uchar)((data_complete ? FD_SHRED_DATA_FLAG_DATA_COMPLETE : 0) |
                                 (slot_complete ? FD_SHRED_DATA_FLAG_SLOT_COMPLETE : 0));
  if( opt_hdr ) {
    complete->is_block_header           = 1;
    complete->block_marker.block_header = *opt_hdr;
  } else if( opt_upd ) {
    complete->is_update_parent           = 1;
    complete->block_marker.update_parent = *opt_upd;
  }
  if( !is_leader && !is_again ) {
    complete->turbine_shred_cnt       = 20UL;
    complete->repair_shred_cnt        = 10UL;
    complete->reconstructed_shred_cnt = 2UL;
    complete->data_shred_rcvd         = 0xFFFFFFFFU;
    complete->parity_shred_rcvd       = 0x0000FFFFU;
    complete->repair_data_rcvd        = 0x000003FFU;
  }
  return fd_repair_fec_complete( self, complete, is_leader, is_again, ts );
}

static fd_repair_fec_t *
complete_hdr_fec( fd_repair_t *     self,
                  ulong             slot,
                  ulong             parent_slot,
                  fd_mr32_t const * parent_dmr,
                  int               slot_complete,
                  fd_mr32_t const * fec_mr,
                  int               is_leader,
                  long              ts ) {
  fd_block_header_t bh = {
    .parent_slot     = parent_slot,
    .parent_block_id = hash_of( parent_dmr )
  };
  return complete_fec( self, slot, parent_slot, 0U, 1, slot_complete, fec_mr, &bh, NULL, is_leader, 0, ts );
}

static fd_mr32_t
compute_ref_dmr( ulong             parent_slot,
                 fd_mr32_t const * parent_dmr,
                 fd_mr32_t const * fec_mrs,
                 uint              fec_cnt ) {
  FD_TEST( fd_repair_footprint( 4UL, 32UL, TEST_BLK_FECS ) <= sizeof(scratch_mem) );
  fd_repair_t * ref = fd_repair_join( fd_repair_new( scratch_mem, 4UL, 32UL, TEST_BLK_FECS, 99UL ) );
  fd_repair_init( ref, parent_slot, parent_dmr, 1 );
  ulong slot = parent_slot + 1UL;
  for( uint k=0U; k<fec_cnt; k++ ) {
    if( k == 0U ) {
      complete_hdr_fec( ref, slot, parent_slot, parent_dmr, fec_cnt == 1U, &fec_mrs[ k ], 0, 1L );
    } else {
      complete_fec( ref, slot, parent_slot, k, 1, k + 1U == fec_cnt, &fec_mrs[ k ], NULL, NULL, 0, 0, 1L );
    }
  }
  fd_repair_blk_t * blk = fd_repair_blk_query_eager( ref, slot );
  FD_TEST( blk && blk->has_dmr );
  fd_mr32_t out = blk->dmr;
  fd_repair_fini( ref );
  return out;
}

static fd_repair_t *
setup_repair( uchar *           buf,
              ulong             root_slot,
              fd_mr32_t const * root_dmr,
              int               snap_has_block_id ) {
  ulong fp = fd_repair_footprint( TEST_SLOT_MAX, TEST_FEC_MAX, TEST_BLK_FECS );
  FD_TEST( fp > 0UL && fp <= sizeof(test_mem) );
  fd_repair_t * r = fd_repair_join( fd_repair_new( buf, TEST_SLOT_MAX, TEST_FEC_MAX, TEST_BLK_FECS, 0x1234UL ) );
  FD_TEST( r );
  if( root_slot != ULONG_MAX ) {
    fd_repair_init( r, root_slot, root_dmr, snap_has_block_id );
  }
  check_invariants( r );
  return r;
}

/* Lifecycle, footprint sizing, 4-byte fecs[], and bitmap helpers. */

static void
test_lifecycle_and_sizing( void ) {
  FD_TEST( fd_repair_align() == 128UL );
  FD_TEST( sizeof(fd_repair_fec_t) <= 96UL );
  FD_TEST( sizeof(fd_repair_slot_meta_t) == 32UL );
  FD_TEST( sizeof(((fd_repair_blk_t *)0)->fecs[ 0 ]) == sizeof(uint) );

  FD_TEST( !fd_repair_footprint( 0UL, 64UL, 16UL ) );
  FD_TEST( !fd_repair_footprint( 16UL, 0UL, 16UL ) );
  FD_TEST( !fd_repair_footprint( 16UL, 64UL, 0UL ) );
  FD_TEST( !fd_repair_footprint( (ulong)UINT_MAX, 64UL, 16UL ) );
  FD_TEST( !fd_repair_footprint( 16UL, (ulong)UINT_MAX, 16UL ) );
  FD_TEST( !fd_repair_footprint( 16UL, 64UL, (ulong)UINT_MAX ) );

  /* Mainnet sizing: slot_max=2048, fec_max=2,621,440, fec_blk_max=512 < 330 MiB
     (~84 MiB reduction from shrinking fd_repair_fec_t from 128 B to 96 B). */
  ulong mainnet_fp = fd_repair_footprint( 2048UL, 2621440UL, 512UL );
  FD_LOG_NOTICE(( "mainnet fd_repair_footprint: %lu bytes (%.2f MiB), sizeof(fd_repair_fec_t)=%lu",
                  mainnet_fp, (double)mainnet_fp / (double)(1UL << 20), sizeof(fd_repair_fec_t) ));
  FD_TEST( mainnet_fp > 0UL );
  FD_TEST( mainnet_fp < (330UL << 20) );

  FD_TEST( !fd_repair_new( NULL, 16UL, 64UL, 16UL, 1UL ) );
  FD_TEST( !fd_repair_new( test_mem + 1, 16UL, 64UL, 16UL, 1UL ) );
  FD_TEST( !fd_repair_join( NULL ) );
  FD_TEST( !fd_repair_join( test_mem + 1 ) );
  FD_TEST( !fd_repair_leave( NULL ) );
  FD_TEST( !fd_repair_delete( NULL ) );
  FD_TEST( !fd_repair_delete( test_mem + 1 ) );

  fd_mr32_t root = mk_mr32( 10UL, 0UL );
  fd_repair_t * r = setup_repair( test_mem, 10UL, &root, 1 );
  FD_TEST( r->blk_max == (FD_VOTOR_EQVOC_MAX + 1UL) * TEST_SLOT_MAX );
  FD_TEST( r->fec_max == TEST_FEC_MAX + FD_REPAIR_INC_FEC_PER_SLOT * TEST_SLOT_MAX );

  /* Bitmap helpers across word boundaries. */
  ulong fp512 = fd_repair_footprint( 4UL, 64UL, 512UL );
  FD_TEST( fp512 <= sizeof(scratch_mem) );
  fd_repair_t * r512 = fd_repair_join( fd_repair_new( scratch_mem, 4UL, 64UL, 512UL, 7UL ) );
  fd_repair_init( r512, 10UL, &root, 1 );
  fd_mr32_t b11_id = mk_mr32( 11UL, 1UL );
  fd_repair_blk_t * b11 = fd_repair_blk_notarized( r512, 11UL, &b11_id );
  FD_TEST( b11 );

  uint test_bits[ 4 ] = { 0U, 63U, 64U, 511U };
  for( ulong i=0UL; i<4UL; i++ ) {
    uint bit = test_bits[ i ];
    FD_TEST( !fd_repair_blk_root_req_test( b11, bit ) );
    FD_TEST( !fd_repair_blk_shred_req_test( b11, bit ) );
    fd_repair_blk_root_req_set( b11, bit );
    fd_repair_blk_shred_req_set( b11, bit );
    FD_TEST( fd_repair_blk_root_req_test( b11, bit ) );
    FD_TEST( fd_repair_blk_shred_req_test( b11, bit ) );
    fd_repair_blk_root_req_clear( b11, bit );
    fd_repair_blk_shred_req_clear( b11, bit );
    FD_TEST( !fd_repair_blk_root_req_test( b11, bit ) );
    FD_TEST( !fd_repair_blk_shred_req_test( b11, bit ) );
  }
  fd_repair_fini( r512 );

  /* Generation bump across fini + re-init. */
  uint gen0 = r->blk_pool[ 0 ].gen;
  fd_repair_fini( r );
  check_invariants( r );
  FD_TEST( r->blk_pool[ 0 ].gen != gen0 && r->blk_pool[ 0 ].gen != 0U );
  fd_repair_init( r, 20UL, &root, 1 );
  check_invariants( r );
  FD_TEST( fd_repair_leave( r ) == test_mem );
  FD_TEST( fd_repair_delete( test_mem ) == test_mem );
}

/* Non-mutating slot_meta query, strict [root+1, root+slot_max)
   bounds, >7 equivocation cap, and zero-abort pool exhaustion safety. */

static void
test_non_mutating_queries_and_window_bounds( void ) {
  fd_mr32_t root = mk_mr32( 100UL, 0UL );
  fd_mr32_t m1   = mk_mr32( 101UL, 1UL );
  fd_mr_t   k1   = { .mr32 = m1 };

  /* Pre-init (root == ULONG_MAX): all entry points except root_advanced are safe no-ops. */
  fd_repair_t * r = setup_repair( test_mem, ULONG_MAX, &root, 1 );
  FD_TEST( !fd_repair_slot_meta_query( r, 101UL ) );
  FD_TEST( !fd_repair_blk_notarized( r, 101UL, &m1 ) );
  FD_TEST( !fd_repair_blk_finalized( r, 101UL, &m1, 1L ) );
  FD_TEST( !fd_repair_blk_parented( r, 101UL, &m1, 100UL, &root, 1U, 1L ) );
  FD_TEST( !fd_repair_fec_notarized( r, 101UL, &m1, 0U, &k1, 1L ) );
  insert_shred_hdr( r, 101UL, 100UL, 100UL, &root, &m1, 1, 1L );
  FD_TEST( !complete_hdr_fec( r, 101UL, 100UL, &root, 1, &m1, 0, 1L ) );
  fd_repair_fec_evicted( r, 101UL, 0U, &k1 );
  fd_repair_slot_catchup( r, 110UL );
  fd_repair_slot_invalidated( r, 101UL, 1, 1L );
  fd_repair_slot_skipped( r, 101UL );
  fd_repair_missing_fec( r );
  fd_repair_blk_dead( r, 101UL, &m1, 0U );
  check_invariants( r );

  /* Initialize at root = 100, window = [101, 116). */
  fd_repair_init( r, 100UL, &root, 1 );

  /* Non-mutating slot_meta_query regression: querying uninitialized or
     aliasing (slot + slot_max) must not overwrite live slot_meta. */
  FD_TEST( !fd_repair_slot_meta_query( r, 105UL ) );
  FD_TEST( r->slot_meta[ 105UL % TEST_SLOT_MAX ].slot == ULONG_MAX );

  FD_TEST( fd_repair_blk_notarized( r, 105UL, &m1 ) );
  fd_repair_slot_meta_t const * meta105 = fd_repair_slot_meta_query( r, 105UL );
  FD_TEST( meta105 && meta105->slot == 105UL );
  FD_TEST( !fd_repair_slot_meta_query( r, 105UL + TEST_SLOT_MAX ) );
  FD_TEST( fd_repair_slot_meta_query( r, 105UL ) == meta105 && meta105->slot == 105UL );

  /* Out-of-window inputs: <= root (0, 99, 100) and >= root + slot_max (116, ULONG_MAX). */
  ulong bad_slots[ 5 ] = { 0UL, 99UL, 100UL, 100UL + TEST_SLOT_MAX, ULONG_MAX };
  ulong used_before    = fd_repair_blk_pool_used( r->blk_pool );
  for( ulong i=0UL; i<5UL; i++ ) {
    ulong s = bad_slots[ i ];
    FD_TEST( !fd_repair_blk_notarized( r, s, &m1 ) );
    FD_TEST( !fd_repair_blk_finalized( r, s, &m1, 1L ) );
    FD_TEST( !fd_repair_blk_parented( r, s, &m1, 100UL, &root, 1U, 1L ) );
    FD_TEST( !fd_repair_fec_notarized( r, s, &m1, 0U, &k1, 1L ) );
    if( s > 100UL && s < ULONG_MAX ) {
      insert_shred_hdr( r, s, 100UL, 100UL, &root, &m1, 1, 1L );
      FD_TEST( !complete_hdr_fec( r, s, 100UL, &root, 1, &m1, 0, 1L ) );
    }
    fd_repair_slot_invalidated( r, s, 1, 1L );
    fd_repair_slot_skipped( r, s );
    fd_repair_blk_dead( r, s, &m1, 0U );
  }
  FD_TEST( fd_repair_blk_pool_used( r->blk_pool ) == used_before );

  /* Malformed shred/FEC bounds: parent_slot < root, idx >= fec_blk_max*32, code shred, misaligned fec_set_idx. */
  insert_shred_hdr( r, 102UL, 99UL, 99UL, &root, &m1, 1, 1L );
  FD_TEST( !complete_hdr_fec( r, 102UL, 99UL, &root, 1, &m1, 0, 1L ) );
  insert_shred_data( r, 102UL, 100UL, (uint)TEST_BLK_FECS, 0U, 0, 0, &m1, 0, 1L );
  FD_TEST( !fd_repair_fec_notarized( r, 105UL, &m1, 17U, &k1, 1L ) );
  FD_TEST( !fd_repair_blk_query_eager( r, 102UL ) );

  /* Byzantine >7 By-ID equivocation cap + FINAL pruning competitors first. */
  insert_shred_hdr( r, 103UL, 100UL, 100UL, &root, &m1, 0, 1L );
  for( ulong j=0UL; j<20UL; j++ ) {
    fd_mr32_t eq_id = mk_mr32( 103UL, 10UL + j );
    fd_repair_blk_t * nb = fd_repair_blk_notarized( r, 103UL, &eq_id );
    if( j < FD_VOTOR_EQVOC_MAX ) FD_TEST( nb != NULL );
    else                         FD_TEST( nb == NULL );
  }
  check_invariants( r );

  /* Finalizing an 8th unseen block_id prunes the 7 notarized competitors and succeeds. */
  fd_mr32_t win_id = mk_mr32( 103UL, 999UL );
  fd_repair_blk_t * win = fd_repair_blk_finalized( r, 103UL, &win_id, 50L );
  FD_TEST( win && win->is_finalized && win->role == FD_REPAIR_ROLE_FINAL );
  FD_TEST( fd_repair_blk_query_eager( r, 103UL ) != NULL ); /* Honest incomplete Turbine stays alive. */
  check_invariants( r );

  /* fec_pool exhaustion safety: tiny fec_max=4, slot_max=3 (fec_total=196, window [11, 13)) flooded with
     incomplete FECs never aborts and never evicts completed above-root FECs. */
  ulong tiny_fp = fd_repair_footprint( 3UL, 4UL, 256UL );
  FD_TEST( tiny_fp && tiny_fp <= sizeof(scratch_mem) );
  fd_repair_t * tiny = fd_repair_join( fd_repair_new( scratch_mem, 3UL, 4UL, 256UL, 55UL ) );
  fd_repair_init( tiny, 10UL, &root, 1 );

  fd_mr32_t cmpl_mr = mk_mr32( 11UL, 0UL );
  FD_TEST( complete_hdr_fec( tiny, 11UL, 10UL, &root, 1, &cmpl_mr, 0, 1L ) );
  fd_mr_t cmpl_key = { .mr32 = cmpl_mr };
  for( uint k=0U; k<250U; k++ ) {
    fd_mr32_t flood_mr = mk_mr32( 12UL, 1000UL + k );
    insert_shred_data( tiny, 12UL, 10UL, k, 1U, 0, 0, &flood_mr, 0, 2L );
  }
  FD_TEST( fd_repair_fec_pool_free( tiny->fec_pool ) == 0UL );
  FD_TEST( fd_repair_fec_query( tiny, 11UL, 0U, &cmpl_key ) != NULL );
  FD_TEST( fd_repair_fec_query( tiny, 11UL, 0U, &cmpl_key )->fec_complete );
  check_invariants( tiny );

  /* Evicting an incomplete FEC returns its fec_pool element. */
  fd_mr_t flood_key = { .mr32 = mk_mr32( 12UL, 1000UL ) };
  fd_repair_fec_evicted( tiny, 12UL, 0U, &flood_key );
  FD_TEST( fd_repair_fec_pool_free( tiny->fec_pool ) == 1UL );
  FD_TEST( !fd_repair_fec_query( tiny, 12UL, 0U, &flood_key ) );
  FD_TEST( fd_repair_fec_query( tiny, 11UL, 0U, &cmpl_key )->fec_complete );
  check_invariants( tiny );
  fd_repair_fini( tiny );
  fd_repair_fini( r );
}

/* Explicit blk->role, 3 role treaps, multi-NOTAR equivocation, and
   promotion flag reset. */

static void
test_roles_treaps_and_equivocation( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Insert 7 NOTAR equivocations in slot 5: all 7 stay ROLE_NOTAR in treaps[ROLE_NOTAR]. */
  fd_repair_blk_t * eq_blks[ FD_VOTOR_EQVOC_MAX ];
  for( ulong i=0UL; i<FD_VOTOR_EQVOC_MAX; i++ ) {
    fd_mr32_t id = mk_mr32( 5UL, i + 1UL );
    eq_blks[ i ] = fd_repair_blk_notarized( r, 5UL, &id );
    FD_TEST( eq_blks[ i ] );
    FD_TEST( eq_blks[ i ]->role == FD_REPAIR_ROLE_NOTAR );
    FD_TEST( eq_blks[ i ]->is_notarized && !eq_blks[ i ]->is_finalized );
  }
  FD_TEST( fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == FD_VOTOR_EQVOC_MAX );
  FD_TEST( fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_EAGER ] ) == 0UL );
  check_invariants( r );

  /* Add eager blocks at slots 4 and 2, final blocks at slots 7 and 3: verify (slot asc, ptr asc) pop order. */
  fd_mr32_t m4 = mk_mr32( 4UL, 1UL ), m2 = mk_mr32( 2UL, 1UL );
  insert_shred_hdr( r, 4UL, 0UL, 0UL, &root, &m4, 0, 1L );
  insert_shred_hdr( r, 2UL, 0UL, 0UL, &root, &m2, 0, 1L );
  fd_mr32_t f7 = mk_mr32( 7UL, 1UL ), f3 = mk_mr32( 3UL, 1UL );
  FD_TEST( fd_repair_blk_finalized( r, 7UL, &f7, 1L ) );
  FD_TEST( fd_repair_blk_finalized( r, 3UL, &f3, 1L ) );

  FD_TEST( fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_FINAL )->slot == 3UL );
  FD_TEST( fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_FINAL )->slot == 7UL );
  FD_TEST( fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_FINAL ) == NULL );

  FD_TEST( fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_EAGER )->slot == 2UL );
  fd_repair_blk_t * e4 = fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_EAGER );
  FD_TEST( e4 && e4->slot == 4UL );

  /* Set scheduler request flags on eq_blks[2], then promote NOTAR -> FINAL:
     all scheduler bitmaps and flags must reset and eq_blks[2] must enter final_treap. */
  fd_repair_blk_t * target = eq_blks[ 2 ];
  target->meta_req    = 1;
  target->highest_req = 1;
  target->orphan_req  = 1;
  fd_repair_blk_root_req_set( target, 3U );
  fd_repair_blk_shred_req_set( target, 7U );

  fd_mr32_t target_id = target->dmr;
  FD_TEST( fd_repair_blk_finalized( r, 5UL, &target_id, 10L ) == target );
  FD_TEST( target->role == FD_REPAIR_ROLE_FINAL );
  FD_TEST( target->in_treap && fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_FINAL ] ) == 1UL );
  FD_TEST( fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 0UL ); /* Competitors pruned. */
  FD_TEST( !target->meta_req && !target->highest_req && !target->orphan_req );
  FD_TEST( !fd_repair_blk_root_req_test( target, 3U ) );
  FD_TEST( !fd_repair_blk_shred_req_test( target, 7U ) );

  /* Re-calling notarized on an already-FINAL slot is a no-op (never demotes FINAL -> NOTAR). */
  FD_TEST( !fd_repair_blk_notarized( r, 5UL, &target_id ) );
  FD_TEST( target->role == FD_REPAIR_ROLE_FINAL && target->is_finalized );
  check_invariants( r );
  fd_repair_fini( r );
}

/* Parent inheritance: role and is_notarized are inherited, is_finalized
   is never propagated to parents, identical regardless of order. */

static void
test_parent_inheritance_order_independence( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t id1  = mk_mr32( 1UL, 0x10UL );
  fd_mr32_t id2  = mk_mr32( 2UL, 0x20UL );
  fd_mr32_t id3  = mk_mr32( 3UL, 0x30UL );
  fd_mr32_t mr1  = mk_mr32( 1UL, 0x11UL );
  fd_mr32_t mr2  = mk_mr32( 2UL, 0x21UL );
  fd_mr32_t mr3  = mk_mr32( 3UL, 0x31UL );

  for( int final_first=0; final_first<2; final_first++ ) {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_repair_slot_invalidated( r, 1UL, 1, 0L );
    fd_repair_slot_invalidated( r, 2UL, 1, 0L );
    fd_repair_slot_invalidated( r, 3UL, 1, 0L );

    if( final_first ) {
      /* FINAL on slot 3 before parent metadata arrives. */
      FD_TEST( fd_repair_blk_finalized( r, 3UL, &id3, 10L ) );
      FD_TEST( fd_repair_blk_parented( r, 3UL, &id3, 2UL, &id2, 1U, 11L ) );
      FD_TEST( fd_repair_blk_parented( r, 2UL, &id2, 1UL, &id1, 1U, 12L ) );
      FD_TEST( !fd_repair_blk_parented( r, 1UL, &id1, 0UL, &root, 1U, 13L ) );
    } else {
      /* NOTAR + parent metadata first, then FINAL on slot 3. */
      FD_TEST( fd_repair_blk_notarized( r, 3UL, &id3 ) );
      FD_TEST( fd_repair_blk_parented( r, 3UL, &id3, 2UL, &id2, 1U, 11L ) );
      FD_TEST( fd_repair_blk_parented( r, 2UL, &id2, 1UL, &id1, 1U, 12L ) );
      FD_TEST( !fd_repair_blk_parented( r, 1UL, &id1, 0UL, &root, 1U, 13L ) );
      FD_TEST( fd_repair_blk_finalized( r, 3UL, &id3, 14L ) );
    }

    fd_repair_blk_t * b1 = fd_repair_blk_query( r, 1UL, &id1 );
    fd_repair_blk_t * b2 = fd_repair_blk_query( r, 2UL, &id2 );
    fd_repair_blk_t * b3 = fd_repair_blk_query( r, 3UL, &id3 );
    FD_TEST( b1 && b2 && b3 );

    /* Scheduling priority role == FINAL on all three, is_notarized == 1 on all three,
       but is_finalized == 1 only on b3. */
    FD_TEST( b1->role == FD_REPAIR_ROLE_FINAL && b1->is_notarized && !b1->is_finalized );
    FD_TEST( b2->role == FD_REPAIR_ROLE_FINAL && b2->is_notarized && !b2->is_finalized );
    FD_TEST( b3->role == FD_REPAIR_ROLE_FINAL && b3->is_notarized &&  b3->is_finalized );

    uint null_blk = (uint)fd_repair_blk_pool_idx_null( r->blk_pool );
    FD_TEST( fd_repair_slot_meta_query( r, 1UL )->final_blk_idx == null_blk );
    FD_TEST( fd_repair_slot_meta_query( r, 2UL )->final_blk_idx == null_blk );
    FD_TEST( fd_repair_slot_meta_query( r, 3UL )->final_blk_idx == fd_repair_blk_pool_idx( r->blk_pool, b3 ) );

    /* Verify Replay ABI out_fec->is_finalized on delivery. */
    fd_mr_t k1 = { .mr32 = mr1 }, k2 = { .mr32 = mr2 }, k3 = { .mr32 = mr3 };
    FD_TEST( fd_repair_fec_notarized( r, 1UL, &id1, 0U, &k1, 20L ) );
    FD_TEST( fd_repair_fec_notarized( r, 2UL, &id2, 0U, &k2, 20L ) );
    FD_TEST( fd_repair_fec_notarized( r, 3UL, &id3, 0U, &k3, 20L ) );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &mr1, 0, 21L );
    complete_hdr_fec( r, 2UL, 1UL, &id1,  1, &mr2, 0, 22L );
    complete_hdr_fec( r, 3UL, 2UL, &id2,  1, &mr3, 0, 23L );

    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && !out.is_finalized );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && !out.is_finalized );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 3UL &&  out.is_finalized );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }
}

/* Intrusive deliver_q O(1) unlink on prune, skip, finalize, and
   root_advanced while the block is queued. */

static void
test_deliver_q_unlink_on_prune( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Queue 2-FEC By-ID block A on slot 1, pop FEC 0, leave FEC 1 queued on deliver_q. */
  fd_mr32_t idA = mk_mr32( 1UL, 0xA0UL ), mrA0 = mk_mr32( 1UL, 0xA1UL ), mrA1 = mk_mr32( 1UL, 0xA2UL );
  fd_mr_t   kA0 = { .mr32 = mrA0 }, kA1 = { .mr32 = mrA1 };
  fd_repair_slot_invalidated( r, 1UL, 1, 0L );
  fd_repair_blk_t * a = fd_repair_blk_notarized( r, 1UL, &idA );
  fd_repair_blk_parented( r, 1UL, &idA, 0UL, &root, 2U, 1L );
  fd_repair_fec_notarized( r, 1UL, &idA, 0U,               &kA0, 1L );
  fd_repair_fec_notarized( r, 1UL, &idA, FD_FEC_SHRED_CNT, &kA1, 1L );
  complete_hdr_fec( r, 1UL, 0UL, &root, 0, &mrA0, 0, 2L );
  complete_fec    ( r, 1UL, 0UL, 1U, 1, 1, &mrA1, NULL, NULL, 0, 0, 3L );

  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && out.fec_set_idx == 0U );
  FD_TEST( a->in_deliver_q );

  /* Finalize competing block B on slot 1 -> prunes A while A is in deliver_q,
     then reallocate A's blk_pool slot for slot 2. */
  uint a_idx    = (uint)fd_repair_blk_pool_idx( r->blk_pool, a );
  uint a_gen    = a->gen;
  fd_mr32_t idB = mk_mr32( 1UL, 0xB0UL );
  fd_repair_blk_t * b = fd_repair_blk_finalized( r, 1UL, &idB, 10L );
  FD_TEST( b );
  fd_mr32_t id2 = mk_mr32( 2UL, 0x20UL );
  fd_repair_blk_t * b2 = fd_repair_blk_notarized( r, 2UL, &id2 );
  FD_TEST( b2 );
  FD_TEST( r->blk_pool[ a_idx ].gen != a_gen );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );

  /* Queue block on slot 3, then skip slot 3 while queued -> deliver_q immediately empty. */
  fd_mr32_t mr3 = mk_mr32( 3UL, 1UL );
  insert_shred_hdr( r, 3UL, 0UL, 0UL, &root, &mr3, 1, 1L );
  complete_hdr_fec( r, 3UL, 0UL, &root, 1, &mr3, 0, 2L );
  FD_TEST( fd_repair_has_deliverable( r ) );
  fd_repair_slot_skipped( r, 3UL );
  FD_TEST( !fd_repair_has_deliverable( r ) );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );

  /* Queue block on slot 4, then advance root past slot 4 -> unlinked from deliver_q. */
  fd_mr32_t mr4 = mk_mr32( 4UL, 1UL );
  insert_shred_hdr( r, 4UL, 0UL, 0UL, &root, &mr4, 1, 1L );
  complete_hdr_fec( r, 4UL, 0UL, &root, 1, &mr4, 0, 2L );
  FD_TEST( fd_repair_has_deliverable( r ) );
  fd_mr32_t root5 = mk_mr32( 5UL, 99UL );
  fd_repair_root_advanced( r, 5UL, &root5 );
  FD_TEST( !fd_repair_has_deliverable( r ) );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* 1-FEC post-delivery is_finalized redelivery, including dead-then-
   finalized hard-fork detection for Replay's bhm_map. */

static void
test_post_delivery_finalized_redelivery_and_hard_fork( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  fd_mr32_t m0 = mk_mr32( 1UL, 0UL ), m1 = mk_mr32( 1UL, 1UL ), m2 = mk_mr32( 1UL, 2UL );
  insert_shred_hdr( r, 1UL, 0UL, 0UL, &root, &m0, 0, 10L );
  complete_hdr_fec( r, 1UL, 0UL, &root, 0, &m0, 0, 11L );
  complete_fec    ( r, 1UL, 0UL, 1U, 1, 0, &m1, NULL, NULL, 0, 0, 12L );
  complete_fec    ( r, 1UL, 0UL, 2U, 1, 1, &m2, NULL, NULL, 0, 0, 13L );

  fd_repair_blk_t * blk = fd_repair_blk_query_eager( r, 1UL );
  FD_TEST( blk && blk->has_dmr );
  fd_mr32_t dmr = blk->dmr;

  fd_repair_out_fec_t out;
  int need_rserve = 0;
  for( uint k=0U; k<3U; k++ ) {
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
    FD_TEST( out.slot == 1UL && out.fec_set_idx == k * FD_FEC_SHRED_CNT );
    FD_TEST( !out.is_finalized );
    FD_TEST( out.slot_complete == (k == 2U ? 1 : 0) );
    FD_TEST( need_rserve == (k == 2U ? 1 : 0) );
  }
  FD_TEST( blk->delivered_all && !blk->final_delivered );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );

  /* Votor finalizes slot 1 after all 3 FECs were delivered -> re-emits only FEC 2 with is_finalized==1. */
  FD_TEST( fd_repair_blk_finalized( r, 1UL, &dmr, 50L ) == blk );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
  FD_TEST( out.slot == 1UL && out.fec_set_idx == 2U * FD_FEC_SHRED_CNT );
  FD_TEST( out.slot_complete && out.is_finalized && !need_rserve );
  FD_TEST( !memcmp( out.block_id.uc, dmr.uc, 32UL ) );
  FD_TEST( blk->final_delivered );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );

  /* Duplicate finalize is idempotent. */
  FD_TEST( fd_repair_blk_finalized( r, 1UL, &dmr, 60L ) == blk );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );

  /* Dead-then-finalized hard-fork case on slot 2: still emits 1-FEC is_finalized notification. */
  fd_mr32_t n0 = mk_mr32( 2UL, 0UL );
  insert_shred_hdr( r, 2UL, 1UL, 1UL, &dmr, &n0, 1, 70L );
  complete_hdr_fec( r, 2UL, 1UL, &dmr, 1, &n0, 0, 71L );
  fd_repair_blk_t * b2 = fd_repair_blk_query_eager( r, 2UL );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && !out.is_finalized );
  fd_repair_blk_dead( r, 2UL, &b2->dmr, 0U );
  FD_TEST( b2->dead );
  FD_TEST( fd_repair_blk_finalized( r, 2UL, &b2->dmr, 80L ) == b2 );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.slot_complete && out.is_finalized );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* Parent-independent leader fast-path, out-of-order first FEC,
   0->1 leader promotion, conflicting pre-leader FEC cleanup, and AGAIN backfill. */

static void
test_leader_fast_path_and_promotion( void ) {
  report_spy_t spy = { 0 };
  fd_mr32_t root   = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r  = setup_repair( test_mem, 0UL, &root, 1 );

  /* Queue non-leader block at slot 1 with pending reconsume = 1. */
  fd_mr32_t m1 = mk_mr32( 1UL, 1UL );
  insert_shred_hdr( r, 1UL, 0UL, 0UL, &root, &m1, 1, 1L );
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 2L );
  r->reconsume = 1;

  /* Leader slot 5 whose parent (slot 4, unheld_p4) is not in blk_map.
     Out-of-order FEC 1 (!slot_complete) arrives first -> delivered at head immediately. */
  fd_mr32_t unheld_p4 = mk_mr32( 4UL, 99UL );
  fd_mr32_t l0 = mk_mr32( 5UL, 0UL ), l1 = mk_mr32( 5UL, 1UL ), l2 = mk_mr32( 5UL, 2UL );
  complete_fec( r, 5UL, 4UL, 1U, 1, 0, &l1, NULL, NULL, 1, 0, 10L );

  fd_repair_blk_t * lblk = fd_repair_blk_query_eager( r, 5UL );
  FD_TEST( lblk && lblk->is_leader && lblk->parent == fd_repair_blk_pool_idx_null( r->blk_pool ) );
  FD_TEST( !fd_repair_blk_needs_repair( r, lblk ) && !lblk->in_treap );

  fd_repair_out_fec_t out;
  int need_rserve = 0;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
  FD_TEST( out.slot == 5UL && out.fec_set_idx == FD_FEC_SHRED_CNT && out.is_leader && !out.slot_complete );
  FD_TEST( r->reconsume == 1 ); /* Leader must not clear pending reconsume. */

  /* Complete FEC 0 (header) and FEC 2 (slot_complete) -> delivers 0, 1, 2 with computed DMR and rserve. */
  complete_hdr_fec( r, 5UL, 4UL, &unheld_p4, 0, &l0, 1, 11L );
  complete_fec    ( r, 5UL, 4UL, 2U, 1, 1,   &l2, NULL, NULL, 1, 0, 12L );
  FD_TEST( lblk->has_dmr && !memcmp( lblk->dmr.uc, compute_ref_dmr( 4UL, &unheld_p4, (fd_mr32_t[]){ l0, l1, l2 }, 3U ).uc, 32UL ) );

  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) && out.slot == 5UL && out.fec_set_idx == 0U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) && out.slot == 5UL && out.fec_set_idx == 32U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) && out.slot == 5UL && out.fec_set_idx == 64U && out.slot_complete && need_rserve );
  FD_TEST( r->reconsume == 1 );

  /* Now slot 1 pops and consumes reconsume. */
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && !out.is_leader );
  FD_TEST( r->reconsume == 0 );

  /* 0 -> 1 leader promotion after bogus/conflicting Turbine shred + invalidation + AGAIN mask backfill:
     verify zero fec_pool leak. */
  fd_mr32_t stale_mr = mk_mr32( 6UL, 88UL ), real_mr = mk_mr32( 6UL, 1UL );
  insert_shred_hdr( r, 6UL, 0UL, 0UL, &root, &stale_mr, 0, 20L );
  fd_repair_slot_invalidated( r, 6UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, 21L );
  FD_TEST( fd_repair_slot_meta_query( r, 6UL )->invalidated );

  complete_hdr_fec( r, 6UL, 0UL, &root, 1, &real_mr, 1, 22L );
  fd_repair_blk_t * b6 = fd_repair_blk_query_eager( r, 6UL );
  FD_TEST( b6 && b6->is_leader && b6->has_dmr && !fd_repair_slot_meta_query( r, 6UL )->invalidated );

  /* Conflicting non-leader shred on active leader slot 6 is ignored without leaking fec_pool. */
  fd_mr32_t byz_mr = mk_mr32( 6UL, 99UL );
  insert_shred_data( r, 6UL, 0UL, 0U, 5U, 0, 0, &byz_mr, 0, 23L );

  /* FEC_COMPLETE_AGAIN does not set masks, then real FEC_COMPLETE backfills masks once. */
  fd_mr_t real_key = { .mr32 = real_mr };
  fd_repair_fec_t * f6 = fd_repair_fec_query( r, 6UL, 0U, &real_key );
  FD_TEST( f6 && !f6->masks_set && f6->data_rcvd == 0U );
  complete_fec( r, 6UL, 0UL, 0U, 1, 1, &real_mr, NULL, NULL, 0, 1, 24L );
  FD_TEST( !f6->masks_set && f6->data_rcvd == 0U );
  complete_fec( r, 6UL, 0UL, 0U, 1, 1, &real_mr, NULL, NULL, 0, 0, 25L );
  FD_TEST( f6->masks_set && f6->data_rcvd == 0xFFFFFFFFU && f6->parity_rcvd == 0x0000FFFFU );

  drain_reports( r, &spy );
  FD_TEST( spy.cnt >= 2UL );
  check_invariants( r );
  fd_repair_fini( r );
}

/* Honest Turbine + Cert coexistence and bidirectional stream-preserving
   dedup() across all (eager->delivered_any, notar->delivered_any) combinations. */

static void
test_honest_coexistence_and_bidirectional_dedup( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t m0   = mk_mr32( 1UL, 0UL );
  fd_mr32_t m1   = mk_mr32( 1UL, 1UL );
  fd_mr32_t dmr1 = compute_ref_dmr( 0UL, &root, (fd_mr32_t[]){ m0, m1 }, 2U );

  /* Case A (eager->delivered_any == 1, notar->delivered_any == 0):
     Replay opened {slot=1, 0} -> dedup keeps eager (is_known == 0). */
  {
    report_spy_t spy = { 0 };
    fd_repair_t * r  = setup_repair( test_mem, 0UL, &root, 1 );

    insert_shred_hdr( r, 1UL, 0UL, 0UL, &root, &m0, 0, 10L );
    complete_hdr_fec( r, 1UL, 0UL, &root, 0, &m0, 0, 11L );

    /* NOTAR arrives while Turbine is mid-flight -> must not cancel honest Turbine. */
    fd_repair_blk_t * notar = fd_repair_blk_notarized( r, 1UL, &dmr1 );
    fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 1UL );
    FD_TEST( notar && eager && notar != eager && !fd_repair_slot_meta_query( r, 1UL )->invalidated );

    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 1UL && out.fec_set_idx == 0U && out.is_known == 0 );

    complete_fec( r, 1UL, 0UL, 1U, 1, 1, &m1, NULL, NULL, 0, 0, 12L );
    drain_reports( r, &spy );
    FD_TEST( fd_repair_blk_query( r, 1UL, &dmr1 ) == eager );
    FD_TEST( eager->is_notarized && !eager->is_by_id && spy.cnt == 1UL );

    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 1UL && out.fec_set_idx == FD_FEC_SHRED_CNT && out.is_known == 0 && out.slot_complete );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Case B (eager->delivered_any == 0, notar->delivered_any == 1):
     Window-start slot 4 where eager's prefix bank is stalled on dead_fec_idx
     before delivering, so notar opens {slot=4, dmr4} (is_known == 1); when
     Turbine finishes FEC 1 (completing dmr4), dedup keeps notar (is_known == 1)
     and donates FEC 1 without switching Replay's stream key mid-slot. */
  {
    report_spy_t spy = { 0 };
    fd_repair_t * r  = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t f0     = mk_mr32( 4UL, 0UL );
    fd_mr32_t f1     = mk_mr32( 4UL, 1UL );
    fd_mr32_t dmr4   = compute_ref_dmr( 0UL, &root, (fd_mr32_t[]){ f0, f1 }, 2U );

    fd_repair_blk_t * notar = fd_repair_blk_notarized( r, 4UL, &dmr4 );
    fd_repair_blk_parented( r, 4UL, &dmr4, 0UL, &root, 2U, 10L );
    fd_mr_t kf0 = { .mr32 = f0 };
    FD_TEST( fd_repair_fec_notarized( r, 4UL, &dmr4, 0U, &kf0, 10L ) );

    insert_shred_hdr( r, 4UL, 0UL, 0UL, &root, &f0, 0, 11L );
    complete_hdr_fec( r, 4UL, 0UL, &root, 0, &f0, 0, 12L );
    fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 4UL );
    FD_TEST( eager && !eager->delivered_any );

    /* Prefix SLOT_DEAD stalls eager before eager pops -> wakes notar to deliver FEC 0. */
    fd_repair_blk_dead( r, 4UL, &mr32_null, 0U );
    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 4UL && out.fec_set_idx == 0U && out.is_known == 1 );
    FD_TEST( notar->delivered_any && !eager->delivered_any );

    /* Turbine completes FEC 1 before notar even got FecSetRoot(FEC 1) ->
       dedup keeps notar (is_known == 1), donates FEC 1, and delivers FEC 1 on {4, dmr4}. */
    complete_fec( r, 4UL, 0UL, 1U, 1, 1, &f1, NULL, NULL, 0, 0, 13L );
    drain_reports( r, &spy );
    FD_TEST( fd_repair_blk_query( r, 4UL, &dmr4 ) == notar );
    FD_TEST( notar->is_by_id && notar->buff_fec_cnt == 2U && spy.cnt == 1UL );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 4UL && out.fec_set_idx == FD_FEC_SHRED_CNT && out.is_known == 1 && out.slot_complete );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Case C (0, 0): Both eager and notar complete on slot 2 while parent slot 1 is unheld ->
     dedup keeps notar (is_known == 1) and transfers eager's children. */
  {
    report_spy_t spy = { 0 };
    fd_repair_t * r  = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t s2_m0  = mk_mr32( 2UL, 0UL );
    fd_mr32_t dmr2   = compute_ref_dmr( 1UL, &dmr1, &s2_m0, 1U );
    fd_mr32_t s3_m0  = mk_mr32( 3UL, 0UL );

    fd_repair_blk_t * n2 = fd_repair_blk_notarized( r, 2UL, &dmr2 );
    insert_shred_hdr( r, 2UL, 1UL, 1UL, &dmr1, &s2_m0, 1, 10L );
    complete_hdr_fec( r, 2UL, 1UL, &dmr1, 1, &s2_m0, 0, 11L );
    drain_reports( r, &spy );
    FD_TEST( fd_repair_blk_query( r, 2UL, &dmr2 ) == n2 && n2->is_by_id && spy.cnt == 1UL );

    insert_shred_hdr( r, 3UL, 2UL, 2UL, &dmr2, &s3_m0, 1, 12L );
    complete_hdr_fec( r, 3UL, 2UL, &dmr2, 1, &s3_m0, 0, 13L );
    FD_TEST( !fd_repair_has_deliverable( r ) );

    /* Complete slot 1 -> cascades through n2 (is_known == 1) then slot 3 (is_known == 0). */
    insert_shred_hdr( r, 1UL, 0UL, 0UL, &root, &m0, 0, 14L );
    complete_hdr_fec( r, 1UL, 0UL, &root, 0, &m0, 0, 15L );
    complete_fec    ( r, 1UL, 0UL, 1U, 1, 1, &m1, NULL, NULL, 0, 0, 16L );

    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && out.is_known == 1 );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && out.is_known == 1 );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.is_known == 1 );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 3UL && out.is_known == 0 );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }
}

/* O(depth) LCRS ancestry walk on REPLAY_SIG_MISSING_FEC, fork
   isolation, contiguous reconsumption, and evicted past-leader replay. */

static void
test_missing_fec_lcrs_reconsume( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Build fork 1: 0 <- 1 (leader, 1 FEC) <- 2 (non-leader, 2 FECs) <- 3 (2 FECs),
     and sibling fork 2: 0 <- 4 (1 FEC). */
  fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 1, 10L );
  fd_mr32_t d1 = fd_repair_blk_query_eager( r, 1UL )->dmr;

  fd_mr32_t m20 = mk_mr32( 2UL, 0UL ), m21 = mk_mr32( 2UL, 1UL );
  complete_hdr_fec( r, 2UL, 1UL, &d1, 0, &m20, 0, 11L );
  complete_fec    ( r, 2UL, 1UL, 1U, 1, 1, &m21, NULL, NULL, 0, 0, 12L );
  fd_mr32_t d2 = fd_repair_blk_query_eager( r, 2UL )->dmr;

  fd_mr32_t m4 = mk_mr32( 4UL, 0UL );
  complete_hdr_fec( r, 4UL, 0UL, &root, 1, &m4, 0, 13L );
  fd_repair_blk_t * b4 = fd_repair_blk_query_eager( r, 4UL );

  fd_repair_out_fec_t out;
  while( fd_repair_deliver_pop( r, &out, NULL, NULL ) ) {}
  FD_TEST( b4->delivered_all && b4->cons_fec_cnt == 1U );

  /* Queue FEC 0 of slot 3 (parent d2) on deliver_q, then fire fd_repair_missing_fec()
     with no new network packets. */
  fd_mr32_t m30 = mk_mr32( 3UL, 0UL ), m31 = mk_mr32( 3UL, 1UL );
  complete_hdr_fec( r, 3UL, 2UL, &d2, 0, &m30, 0, 14L );
  FD_TEST( fd_repair_has_deliverable( r ) );

  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 0 ); /* Immediately triggered on deliver_q head. */
  FD_TEST( b4->delivered_all && b4->cons_fec_cnt == 1U ); /* Unrelated fork 2 untouched. */

  /* Also queue fork 2's child slot 5 while reconsume is active: reconsumed chain
     (1 -> 2 -> 3) must stay contiguous ahead of slot 5. */
  fd_mr32_t m5 = mk_mr32( 5UL, 0UL );
  complete_hdr_fec( r, 5UL, 4UL, &b4->dmr, 1, &m5, 0, 15L );

  /* Past leader slot 1 reconsumes with is_leader == 0 and non-zero block_id so Replay
     can rebuild an evicted bank without hitting PROCESS_FEC_SKIP. */
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && !out.is_leader && !memcmp( out.block_id.uc, d1.uc, 32UL ) );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.fec_set_idx == 0U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.fec_set_idx == 32U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 3UL && out.fec_set_idx == 0U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 5UL && out.fec_set_idx == 0U );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );

  /* Empty deliver_q when fd_repair_missing_fec() arrives: arms reconsume = 1 until FEC 1 of slot 3 arrives. */
  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 1 );
  complete_fec( r, 3UL, 2UL, 1U, 1, 1, &m31, NULL, NULL, 0, 0, 16L );
  FD_TEST( r->reconsume == 0 );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.fec_set_idx == 0U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.fec_set_idx == 32U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 3UL && out.fec_set_idx == 0U );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 3UL && out.fec_set_idx == 32U && out.slot_complete );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );

  check_invariants( r );
  fd_repair_fini( r );
}

/* Full 6-rule Turbine UpdateParent, all 6 arrival orders,
   SLOT_DEAD prefix rescue, and By-ID FLH UpdateParent prefix-skip. */

static void
test_update_parent_turbine_and_by_id_flh( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );

  /* All 6 arrival orders of (shred_up 32k, last_dc k-1, complete k-1, complete k)
     guarantee FEC k is never delivered on the old parent. */
  static int const orders[ 6 ][ 4 ] = {
    { 0, 1, 2, 3 }, { 0, 1, 3, 2 }, { 0, 3, 1, 2 },
    { 1, 0, 2, 3 }, { 1, 0, 3, 2 }, { 1, 2, 0, 3 }
  };
  for( ulong o=0UL; o<6UL; o++ ) {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t m1 = mk_mr32( 1UL, 0UL ), m3 = mk_mr32( 3UL, 0UL );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 1L );
    fd_mr32_t d1 = fd_repair_blk_query_eager( r, 1UL )->dmr;
    complete_hdr_fec( r, 3UL, 1UL, &d1,   1, &m3, 0, 2L );
    fd_mr32_t d3 = fd_repair_blk_query_eager( r, 3UL )->dmr;

    fd_repair_out_fec_t out;
    while( fd_repair_deliver_pop( r, &out, NULL, NULL ) ) {}

    fd_mr32_t m40 = mk_mr32( 4UL, 0UL ), m41 = mk_mr32( 4UL, 1UL ), m42 = mk_mr32( 4UL, 2UL );
    insert_shred_hdr( r, 4UL, 3UL, 3UL, &d3, &m40, 0, 3L );
    complete_hdr_fec( r, 4UL, 3UL, &d3, 0, &m40, 0, 4L );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 4UL && out.fec_set_idx == 0U && out.parent_slot == 3UL );

    fd_update_parent_t upd = { .new_parent_slot = 1UL, .new_parent_block_id = hash_of( &d1 ) };
    for( ulong step=0UL; step<4UL; step++ ) {
      switch( orders[ o ][ step ] ) {
      case 0:
        insert_shred_up( r, 4UL, 3UL, 2U, 1, 1UL, &d1, &m42, 5L );
        break;
      case 1:
        insert_shred_data( r, 4UL, 3UL, 1U, 31U, 1, 0, &m41, 0, 6L );
        break;
      case 2:
        complete_fec( r, 4UL, 3UL, 1U, 1, 0, &m41, NULL, NULL, 0, 0, 7L );
        break;
      case 3:
        complete_fec( r, 4UL, 3UL, 2U, 1, 1, &m42, NULL, &upd, 0, 0, 8L );
        break;
      }
      while( fd_repair_deliver_pop( r, &out, NULL, NULL ) ) {
        if( out.slot == 4UL && out.fec_set_idx == 64U ) {
          FD_TEST( out.parent_slot == 1UL && out.update_parent_fec_idx == 64U );
        }
      }
      check_invariants( r );
    }
    fd_repair_blk_t * e4 = fd_repair_blk_query_eager( r, 4UL );
    FD_TEST( e4 && e4->init_fec_cnt == 2U && e4->delivered_all && e4->parent_slot == 1UL );
    fd_repair_fini( r );
  }

  /* SLOT_DEAD prefix rescue vs post-marker death. */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t m1 = mk_mr32( 1UL, 0UL ), m3 = mk_mr32( 3UL, 0UL );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 1L );
    fd_mr32_t d1 = fd_repair_blk_query_eager( r, 1UL )->dmr;
    complete_hdr_fec( r, 3UL, 1UL, &d1,   1, &m3, 0, 2L );
    fd_mr32_t d3 = fd_repair_blk_query_eager( r, 3UL )->dmr;
    fd_repair_out_fec_t out;
    while( fd_repair_deliver_pop( r, &out, NULL, NULL ) ) {}

    fd_mr32_t m40 = mk_mr32( 4UL, 0UL ), m41 = mk_mr32( 4UL, 1UL ), m42 = mk_mr32( 4UL, 2UL ), m43 = mk_mr32( 4UL, 3UL );
    insert_shred_hdr( r, 4UL, 3UL, 3UL, &d3, &m40, 0, 3L );
    complete_hdr_fec( r, 4UL, 3UL, &d3, 0, &m40, 0, 4L );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 4UL && out.fec_set_idx == 0U );

    /* Optimistic prefix dies at FEC 0 before UpdateParent is known -> held, not invalidated. */
    fd_repair_blk_dead( r, 4UL, &mr32_null, 0U );
    FD_TEST( !fd_repair_slot_meta_query( r, 4UL )->invalidated );
    complete_fec( r, 4UL, 3UL, 1U, 1, 0, &m41, NULL, NULL, 0, 0, 5L );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) ); /* FEC 1 held while dead_fec_idx != UINT_MAX. */

    /* UpdateParent at FEC 2 rescues slot 4 onto slot 1 (preserving blk->orphan_req bijection). */
    fd_repair_blk_query_eager( r, 4UL )->orphan_req = 1;
    fd_update_parent_t upd = { .new_parent_slot = 1UL, .new_parent_block_id = hash_of( &d1 ) };
    complete_fec( r, 4UL, 3UL, 2U, 1, 0, &m42, NULL, &upd, 0, 0, 6L );
    FD_TEST( fd_repair_blk_query_eager( r, 4UL )->orphan_req == 1 );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 4UL && out.fec_set_idx == 64U && out.parent_slot == 1UL );

    /* Late SLOT_DEAD for old prefix (latest_fec_idx = 32 < 64) is ignored. */
    fd_repair_blk_dead( r, 4UL, &mr32_null, 32U );
    FD_TEST( !fd_repair_slot_meta_query( r, 4UL )->invalidated );

    /* SLOT_DEAD at/after UpdateParent (latest_fec_idx = 64 >= 64) kills the block. */
    fd_repair_blk_dead( r, 4UL, &mr32_null, 64U );
    FD_TEST( fd_repair_slot_meta_query( r, 4UL )->invalidated );
    complete_fec( r, 4UL, 3UL, 3U, 1, 1, &m43, NULL, NULL, 0, 0, 7L );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* By-ID FLH UpdateParent prefix-skip (up_first=0 and up_first=1) + bad header last -> hard_dead. */
  for( int up_first=0; up_first<2; up_first++ ) {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_repair_slot_invalidated( r, 4UL, 1, 0L );

    fd_mr32_t id4 = mk_mr32( 4UL, 0x4DUL ), p3 = mk_mr32( 3UL, 0x30UL );
    fd_mr32_t f0  = mk_mr32( 4UL, 0UL ), f1 = mk_mr32( 4UL, 1UL ), f2 = mk_mr32( 4UL, 2UL );
    fd_mr_t   k0  = { .mr32 = f0 }, k1 = { .mr32 = f1 }, k2 = { .mr32 = f2 };

    fd_repair_blk_t * n4 = fd_repair_blk_notarized( r, 4UL, &id4 );
    fd_repair_blk_parented( r, 4UL, &id4, 0UL, &root, 3U, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 0U,  &k0, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 32U, &k1, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 64U, &k2, 1L );

    fd_block_header_t  bh  = { .parent_slot = 3UL, .parent_block_id = hash_of( &p3 ) };
    fd_update_parent_t upd = { .new_parent_slot = 0UL, .new_parent_block_id = hash_of( &root ) };
    fd_repair_out_fec_t out;

    if( up_first ) {
      complete_fec( r, 4UL, 3UL, 2U, 1, 1, &f2, NULL, &upd, 0, 0, 2L );
    }
    complete_fec( r, 4UL, 3UL, 0U, 0, 0, &f0, &bh,  NULL, 0, 0, 3L );
    complete_fec( r, 4UL, 3UL, 1U, 1, 0, &f1, NULL, NULL, 0, 0, 4L );
    if( !up_first ) {
      FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) ); /* Prefix held. */
      complete_fec( r, 4UL, 3UL, 2U, 1, 1, &f2, NULL, &upd, 0, 0, 5L );
    }

    FD_TEST( n4->init_fec_cnt == 2U && !n4->hard_dead );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 4UL && out.fec_set_idx == 64U && out.update_parent_fec_idx == 64U && out.slot_complete );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Bad By-ID header arriving last (hdr == upd -> rule violation) marks hard_dead. */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_repair_slot_invalidated( r, 4UL, 1, 0L );
    fd_mr32_t id4 = mk_mr32( 4UL, 0x4EUL );
    fd_mr32_t f0  = mk_mr32( 4UL, 0UL ), f1 = mk_mr32( 4UL, 1UL ), f2 = mk_mr32( 4UL, 2UL );
    fd_mr_t   k0  = { .mr32 = f0 }, k1 = { .mr32 = f1 }, k2 = { .mr32 = f2 };
    fd_repair_blk_t * n4 = fd_repair_blk_notarized( r, 4UL, &id4 );
    fd_repair_blk_parented( r, 4UL, &id4, 0UL, &root, 3U, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 0U,  &k0, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 32U, &k1, 1L );
    fd_repair_fec_notarized( r, 4UL, &id4, 64U, &k2, 1L );

    fd_block_header_t  bh  = { .parent_slot = 0UL, .parent_block_id = hash_of( &root ) };
    fd_update_parent_t upd = { .new_parent_slot = 0UL, .new_parent_block_id = hash_of( &root ) };
    complete_fec( r, 4UL, 0UL, 1U, 1, 0, &f1, NULL, NULL, 0, 0, 2L );
    complete_fec( r, 4UL, 0UL, 2U, 1, 1, &f2, NULL, &upd, 0, 0, 3L );
    complete_fec( r, 4UL, 0UL, 0U, 0, 0, &f0, &bh,  NULL, 0, 0, 4L );
    FD_TEST( n4->hard_dead && !n4->in_treap && !n4->in_deliver_q );
    fd_repair_out_fec_t out;
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }
}

/* Genesis parent_slot==0 ({0} block_id) and legacy !snap_has_block_id
   root wildcard + parent_block_id remapping. */

static void
test_genesis_and_legacy_snapshot_wildcard( void ) {
  /* Genesis root == 0, root_dmr == {0}. */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &mr32_null, 1 );
    fd_mr32_t m1 = mk_mr32( 1UL, 0UL ), id2 = mk_mr32( 2UL, 0x20UL ), m2 = mk_mr32( 2UL, 1UL );

    /* Headerless entry-batch shred 0 on window-start slot 4 naming parent_off=4 (slot 0) must not link. */
    fd_mr32_t m4 = mk_mr32( 4UL, 0UL );
    insert_shred_up( r, 4UL, 0UL, 0U, 0, 0UL, &mr32_null, &m4, 1L );
    FD_TEST( fd_repair_blk_query_eager( r, 4UL )->parent == fd_repair_blk_pool_idx_null( r->blk_pool ) );

    /* Valid BlockHeader naming (0, {0}) links, computes non-zero DMR, and delivers. */
    insert_shred_hdr( r, 1UL, 0UL, 0UL, &mr32_null, &m1, 1, 2L );
    complete_hdr_fec( r, 1UL, 0UL, &mr32_null, 1, &m1, 0, 3L );
    fd_repair_blk_t * b1 = fd_repair_blk_query_eager( r, 1UL );
    FD_TEST( b1 && b1->has_dmr && memcmp( b1->dmr.uc, mr32_null.uc, 32UL ) != 0 );

    /* By-ID block naming (0, {0}) also links and delivers. */
    fd_repair_slot_invalidated( r, 2UL, 1, 0L );
    fd_repair_blk_notarized( r, 2UL, &id2 );
    fd_repair_blk_parented( r, 2UL, &id2, 0UL, &mr32_null, 1U, 4L );
    fd_mr_t k2 = { .mr32 = m2 };
    fd_repair_fec_notarized( r, 2UL, &id2, 0U, &k2, 4L );
    complete_hdr_fec( r, 2UL, 0UL, &mr32_null, 1, &m2, 0, 5L );

    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL );
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL );

    /* Once root advances to 1, zero parent_dmr on parent_slot == 1 is rejected. */
    fd_repair_root_advanced( r, 1UL, &b1->dmr );
    fd_mr32_t m3 = mk_mr32( 3UL, 0UL );
    insert_shred_hdr( r, 3UL, 1UL, 1UL, &mr32_null, &m3, 1, 6L );
    FD_TEST( fd_repair_slot_meta_query( r, 3UL )->invalidated );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Legacy snapshot (!snap_has_block_id) at slot 100. */
  {
    fd_mr32_t real_snap_dmr  = mk_mr32( 100UL, 0xAAUL );
    fd_mr32_t replay_init_id = mk_mr32( 100UL, 0xBBUL );
    fd_repair_t * r = setup_repair( test_mem, 100UL, &mr32_null, 0 );

    /* Replay sends root_advanced(100, &replay_init_id) after genesis/manifest hash computation. */
    fd_repair_root_advanced( r, 100UL, &replay_init_id );
    FD_TEST( !memcmp( r->root_dmr.uc, replay_init_id.uc, 32UL ) );

    /* Direct child slot 101 carries real_snap_dmr in BlockHeader -> matches via wildcard. */
    fd_mr32_t m101 = mk_mr32( 101UL, 0UL );
    insert_shred_hdr( r, 101UL, 100UL, 100UL, &real_snap_dmr, &m101, 1, 10L );
    complete_hdr_fec( r, 101UL, 100UL, &real_snap_dmr, 1, &m101, 0, 11L );

    fd_repair_blk_t * b101 = fd_repair_blk_query_eager( r, 101UL );
    FD_TEST( b101 && b101->has_dmr );
    /* Cryptographic DMR and rserve_blk preserve real_snap_dmr, while out_fec remaps to replay_init_id. */
    fd_mr32_t expected_dmr = compute_ref_dmr( 100UL, &real_snap_dmr, &m101, 1U );
    FD_TEST( !memcmp( b101->dmr.uc, expected_dmr.uc, 32UL ) );

    fd_repair_out_blk_t rserve_blk;
    FD_TEST( fd_repair_fill_rserve_blk( r, b101, &rserve_blk ) > 0UL );
    FD_TEST( !memcmp( rserve_blk.parent_block_id.uc, real_snap_dmr.uc, 32UL ) );

    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 101UL );
    FD_TEST( !memcmp( out.parent_block_id.uc, replay_init_id.uc, 32UL ) );

    /* Once root advances to 101, wildcard is permanently disabled. */
    fd_repair_root_advanced( r, 101UL, &expected_dmr );
    fd_mr32_t wrong_p = mk_mr32( 101UL, 0xFFUL ), m102 = mk_mr32( 102UL, 0UL );
    insert_shred_hdr( r, 102UL, 101UL, 101UL, &wrong_p, &m102, 1, 12L );
    complete_hdr_fec( r, 102UL, 101UL, &wrong_p, 1, &m102, 0, 13L );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }
}

/* Header-only fd_fec_complete_t guard-page out-of-bounds check,
   cold missing-header invalidation, bit-exact fd_blockdb DMR/rserve proofs,
   FEC eviction, duplicate shreds, and O(slot_max) root jump. */

static void
test_hdr_only_fec_complete_dmr_rserve_and_eviction( void ) {
  report_spy_t spy = { 0 };
  fd_mr32_t root   = mk_mr32( 100UL, 0UL );

  /* Guard-page fd_fec_complete_t test: the payload of a 1-shred FEC must
     not be read. */
  ulong page_sz = (ulong)sysconf( _SC_PAGESIZE );
  uchar * pages = mmap( NULL, 2UL * page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( pages != MAP_FAILED );
  FD_TEST( mprotect( pages + page_sz, page_sz, PROT_NONE ) == 0 );

  ulong guard_off = fd_ulong_align_dn( page_sz - sizeof(fd_fec_complete_t), alignof(fd_fec_complete_t) );
  fd_fec_complete_t * guard_cmpl = (fd_fec_complete_t *)(pages + guard_off);
  memset( guard_cmpl, 0, sizeof(fd_fec_complete_t) );
  fd_shred_t * guard_hdr     = &guard_cmpl->last_shred_hdr;
  guard_hdr->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  guard_hdr->slot            = 101UL;
  guard_hdr->idx             = 0U; /* 1-shred FEC. */
  guard_hdr->fec_set_idx     = 0U;
  guard_hdr->data.parent_off = 1U;
  guard_hdr->data.flags      = FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE;
  guard_hdr->data.size       = 1000U; /* Would read into PROT_NONE page if payload were touched. */
  guard_cmpl->turbine_shred_cnt = 1UL;
  guard_cmpl->data_shred_rcvd   = 1U;
  guard_cmpl->parity_shred_rcvd = 1U;

  fd_repair_t * r = setup_repair( test_mem, 100UL, &root, 1 );
  fd_mr32_t m101  = mk_mr32( 101UL, 0UL );
  memcpy( guard_cmpl->merkle_root.uc, m101.uc, sizeof(fd_mr32_t) );
  guard_cmpl->is_block_header           = 1;
  guard_cmpl->block_marker.block_header = (fd_block_header_t){ .parent_slot = 100UL, .parent_block_id = hash_of( &root ) };
  FD_TEST( fd_repair_fec_complete( r, guard_cmpl, 0, 0, 100L ) );
  drain_reports( r, &spy );
  FD_TEST( spy.cnt == 1UL && spy.last_slot == 101UL );

  /* Cold FEC_COMPLETE on non-window-start slot 102 with block_header == NULL -> INVALID_BLOCK_HEADER. */
  guard_hdr->slot = 102UL;
  guard_hdr->data.parent_off = 2U;
  fd_mr32_t m102 = mk_mr32( 102UL, 0UL );
  memcpy( guard_cmpl->merkle_root.uc, m102.uc, sizeof(fd_mr32_t) );
  guard_cmpl->is_block_header = 0;
  fd_repair_fec_complete( r, guard_cmpl, 0, 0, 101L );
  FD_TEST( fd_repair_slot_meta_query( r, 102UL )->invalidated );
  FD_TEST( fd_repair_blk_query_eager( r, 102UL )->telemetry.cancelled_reason == FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER );
  FD_TEST( munmap( pages, 2UL * page_sz ) == 0 );

  /* FEC eviction + duplicate shred count + O(slot_max) huge root jump + unheld root orphan linking. */
  fd_mr32_t m103 = mk_mr32( 103UL, 0UL );
  fd_mr_t   k103 = { .mr32 = m103 };
  insert_shred_hdr( r, 103UL, 100UL, 100UL, &root, &m103, 0, 110L );
  insert_shred_data( r, 103UL, 100UL, 0U, 5U, 0, 0, &m103, 0, 111L );
  insert_shred_data( r, 103UL, 100UL, 0U, 5U, 0, 0, &m103, 1, 112L );
  fd_repair_fec_t * f103 = fd_repair_fec_query( r, 103UL, 0U, &k103 );
  FD_TEST( f103 && f103->dup_shred_cnt == 1U && f103->data_rcvd != 0U );

  fd_repair_blk_t * b103 = fd_repair_blk_query_eager( r, 103UL );
  fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_EAGER );
  /* FEC 0 already pinned hdr_known, so eviction keeps its root and clears data_rcvd. */
  fd_repair_fec_evicted( r, 103UL, 0U, &k103 );
  FD_TEST( fd_repair_fec_query( r, 103UL, 0U, &k103 ) == f103 && f103->data_rcvd == 0U && b103->in_treap );
  /* Non-header incomplete FEC 1 is reclaimed on eviction. */
  fd_mr32_t m103_1 = mk_mr32( 103UL, 1UL );
  fd_mr_t   k103_1 = { .mr32 = m103_1 };
  insert_shred_data( r, 103UL, 100UL, 1U, 3U, 0, 0, &m103_1, 0, 113L );
  FD_TEST( fd_repair_fec_query( r, 103UL, 32U, &k103_1 ) != NULL );
  fd_repair_fec_evicted( r, 103UL, 32U, &k103_1 );
  FD_TEST( !fd_repair_fec_query( r, 103UL, 32U, &k103_1 ) );

  /* Huge root jump (100 -> 1,000,000) finishes instantaneously in O(slot_max),
     and unheld root advance links waiting orphans. */
  fd_mr32_t root_1m = mk_mr32( 1000000UL, 1UL );
  fd_repair_root_advanced( r, 1000000UL, &root_1m );
  FD_TEST( r->root == 1000000UL && fd_repair_blk_pool_used( r->blk_pool ) == 1UL );

  fd_mr32_t unheld_1m2 = mk_mr32( 1000002UL, 7UL ), child_mr = mk_mr32( 1000003UL, 0UL );
  insert_shred_hdr( r, 1000003UL, 1000002UL, 1000002UL, &unheld_1m2, &child_mr, 1, 200L );
  complete_hdr_fec( r, 1000003UL, 1000002UL, &unheld_1m2, 1, &child_mr, 0, 201L );
  fd_repair_out_fec_t out;
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  fd_repair_root_advanced( r, 1000002UL, &unheld_1m2 );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1000003UL );
  check_invariants( r );
  fd_repair_fini( r );

  /* Bit-exact fd_repair_compute_dmr + fd_repair_fill_rserve_blk against fd_blockdb + serde proofs. */
  ulong fp512 = fd_repair_footprint( 32UL, 2048UL, FD_FEC_BLK_MAX );
  FD_TEST( fp512 <= sizeof(test_mem) );
  fd_repair_t * r512 = fd_repair_join( fd_repair_new( test_mem, 32UL, 2048UL, FD_FEC_BLK_MAX, 0xABCDUL ) );
  fd_repair_init( r512, 100UL, &root, 1 );

  FD_TEST( fd_blockdb_footprint( 32UL ) <= sizeof(blockdb_mem) );
  fd_blockdb_t * bdb = fd_blockdb_join( fd_blockdb_new( blockdb_mem, 32UL, 0xFEEDUL ) );
  FD_TEST( bdb );

  static uint const cnts[] = { 1U, 2U, 3U, 7U, 32U, 65U, 512U };
  fd_hash_t root_hash = hash_of( &root );
  for( ulong ci=0UL; ci<sizeof(cnts)/sizeof(cnts[ 0 ]); ci++ ) {
    uint  cnt  = cnts[ ci ];
    ulong slot = 101UL + ci;
    for( uint k=0U; k<cnt; k++ ) {
      fd_mr32_t mr = mk_mr32( slot, k );
      if( k == 0U ) complete_hdr_fec( r512, slot, 100UL, &root, cnt == 1U, &mr, 0, 1L );
      else          complete_fec    ( r512, slot, 100UL, k, 1, k + 1U == cnt, &mr, NULL, NULL, 0, 0, 1L );
    }
    fd_repair_blk_t * blk = fd_repair_blk_query_eager( r512, slot );
    FD_TEST( blk && blk->has_dmr );

    fd_repair_out_blk_t ob;
    ulong wsz = fd_repair_fill_rserve_blk( r512, blk, &ob );
    FD_TEST( wsz == offsetof( fd_repair_out_blk_t, merkle_roots ) + (ulong)cnt * FD_SHRED_MERKLE_NODE_SZ );

    fd_blockdb_blk_t * db = fd_blockdb_insert( bdb, ob.slot, &ob.block_id, ob.parent_slot,
                                               &ob.parent_block_id, ob.fec_set_cnt, (uchar const *)ob.merkle_roots );
    FD_TEST( db );

    uchar proof[ FD_REPAIR_PROOF_MAX ];
    int pn = fd_blockdb_proof( bdb, db, cnt, proof );
    FD_TEST( pn >= 0 );
    FD_TEST( fd_repair_res_parent_fec_set_count_verify( cnt, 100UL, &root_hash, proof, (ulong)pn * 20UL, &ob.block_id ) == 0 );

    uint sample[ 3 ] = { 0U, cnt / 2U, cnt - 1U };
    for( ulong s=0UL; s<3UL; s++ ) {
      int fn = fd_blockdb_proof( bdb, db, sample[ s ], proof );
      FD_TEST( fn >= 0 );
      FD_TEST( fd_repair_res_fec_set_root_verify( ob.merkle_roots[ sample[ s ] ], proof, (ulong)fn * 20UL,
                                                  &ob.block_id, sample[ s ] * FD_FEC_SHRED_CNT, cnt ) == 0 );
    }
  }

  check_invariants( r512 );
  fd_blockdb_delete( fd_blockdb_leave( bdb ) );
  fd_repair_fini( r512 );
}

/* Exhaustive 7! = 5,040 arrival-order permutations + multi-seed
   Byzantine randomized state-machine fuzzer checking invariants at every step. */

static int
next_perm( uint * p,
           uint   n ) {
  uint i = n - 1U;
  while( i && p[ i - 1U ] >= p[ i ] ) i--;
  if( !i ) return 0;
  uint j = n - 1U;
  while( p[ j ] <= p[ i - 1U ] ) j--;
  uint t = p[ i - 1U ];
  p[ i - 1U ] = p[ j ];
  p[ j ]      = t;
  for( uint l = i, r = n - 1U; l < r; l++, r-- ) {
    t      = p[ l ];
    p[ l ] = p[ r ];
    p[ r ] = t;
  }
  return 1;
}

static void
test_exhaustive_permutations_and_byzantine_stress( void ) {
  /* All 5,040 permutations of 3 ParentAndFecSetCount + 4 FEC completions. */
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t id1  = mk_mr32( 1UL, 0x10UL ), id2 = mk_mr32( 2UL, 0x20UL ), id3 = mk_mr32( 3UL, 0x30UL );
  fd_mr32_t m10  = mk_mr32( 1UL, 0UL ), m11 = mk_mr32( 1UL, 1UL ), m20 = mk_mr32( 2UL, 0UL ), m30 = mk_mr32( 3UL, 0UL );
  fd_mr_t   k10  = { .mr32 = m10 }, k11 = { .mr32 = m11 }, k20 = { .mr32 = m20 }, k30 = { .mr32 = m30 };

  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
  uint  perm[ 7 ] = { 0U, 1U, 2U, 3U, 4U, 5U, 6U };
  ulong perm_cnt  = 0UL;
  do {
    fd_repair_init( r, 0UL, &root, 1 );
    fd_repair_slot_invalidated( r, 1UL, 1, 0L );
    fd_repair_slot_invalidated( r, 2UL, 1, 0L );
    fd_repair_slot_invalidated( r, 3UL, 1, 0L );
    fd_repair_blk_notarized( r, 1UL, &id1 );
    fd_repair_blk_notarized( r, 2UL, &id2 );
    fd_repair_blk_notarized( r, 3UL, &id3 );
    fd_repair_fec_notarized( r, 1UL, &id1, 0U,  &k10, 0L );
    fd_repair_fec_notarized( r, 1UL, &id1, 32U, &k11, 0L );
    fd_repair_fec_notarized( r, 2UL, &id2, 0U,  &k20, 0L );
    fd_repair_fec_notarized( r, 3UL, &id3, 0U,  &k30, 0L );

    for( ulong i=0UL; i<7UL; i++ ) {
      switch( perm[ i ] ) {
      case 0U:
        fd_repair_blk_parented( r, 1UL, &id1, 0UL, &root, 2U, 1L );
        break;
      case 1U:
        fd_repair_blk_parented( r, 2UL, &id2, 1UL, &id1, 1U, 1L );
        break;
      case 2U:
        fd_repair_blk_parented( r, 3UL, &id3, 2UL, &id2, 1U, 1L );
        break;
      case 3U:
        complete_hdr_fec( r, 1UL, 0UL, &root, 0, &m10, 0, 1L );
        break;
      case 4U:
        complete_fec( r, 1UL, 0UL, 1U, 1, 1, &m11, NULL, NULL, 0, 0, 1L );
        break;
      case 5U:
        complete_hdr_fec( r, 2UL, 1UL, &id1, 1, &m20, 0, 1L );
        break;
      default:
        complete_hdr_fec( r, 3UL, 2UL, &id2, 1, &m30, 0, 1L );
        break;
      }
    }

    uint seen[ 4 ] = { 0U, 0U, 0U, 0U };
    uint exp [ 4 ] = { 0U, 2U, 1U, 1U };
    fd_repair_out_fec_t out;
    while( fd_repair_deliver_pop( r, &out, NULL, NULL ) ) {
      FD_TEST( out.slot >= 1UL && out.slot <= 3UL );
      FD_TEST( out.fec_set_idx == seen[ out.slot ] * FD_FEC_SHRED_CNT );
      if( out.slot > 1UL ) FD_TEST( seen[ out.slot - 1UL ] == exp[ out.slot - 1UL ] );
      seen[ out.slot ]++;
    }
    FD_TEST( seen[ 1 ] == 2U && seen[ 2 ] == 1U && seen[ 3 ] == 1U );
    perm_cnt++;
  } while( next_perm( perm, 7U ) );
  FD_TEST( perm_cnt == 5040UL );
  check_invariants( r );
  fd_repair_fini( r );

  /* Multi-seed Byzantine randomized fuzzer verifying check_invariants() every step. */
  for( ulong seed=1UL; seed<=4UL; seed++ ) {
    fd_rng_t _rng[1];
    fd_rng_t * rng  = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
    report_spy_t spy = { 0 };
    fd_mr32_t r0    = mk_mr32( 0UL, seed );
    r = setup_repair( test_mem, 0UL, &r0, (int)(seed & 1UL) );

    for( ulong step=1UL; step<=1500UL; step++ ) {
      uint  op   = fd_rng_uint_roll( rng, 14U );
      ulong slot = r->root + (ulong)fd_rng_uint_roll( rng, (uint)(TEST_SLOT_MAX + 2UL) );
      ulong pslt = (slot > 0UL) ? (slot - 1UL - (ulong)fd_rng_uint_roll( rng, (uint)fd_ulong_min( slot, 3UL ) )) : 0UL;
      uint  ver  = fd_rng_uint_roll( rng, 9U );
      uint  feck = fd_rng_uint_roll( rng, 4U );
      long  ts   = (long)(step * 100UL);

      fd_mr32_t bid = mk_mr32( slot, 100UL + ver );
      fd_mr32_t pid = (pslt == r->root) ? r->root_dmr : mk_mr32( pslt, 100UL + (ver % 3U) );
      fd_mr32_t fmr = mk_mr32( slot * 16UL + feck, ver );
      fd_mr_t   fky = { .mr32 = fmr };

      switch( op ) {
      case 0U: {
        insert_shred_hdr( r, slot, pslt, pslt, &pid, &fmr, feck == 0U && (ver & 1U), ts );
        break;
      }
      case 1U: {
        insert_shred_data( r, slot, pslt, feck, fd_rng_uint_roll( rng, 32U ),
                           (int)(ver & 1U), feck == 2U, &fmr, (int)(ver == 8U), ts );
        break;
      }
      case 2U: {
        insert_shred_up( r, slot, pslt, feck, 1, r->root, &r->root_dmr, &fmr, ts );
        break;
      }
      case 3U: {
        if( feck == 0U ) {
          complete_hdr_fec( r, slot, pslt, &pid, (int)(ver & 1U), &fmr, (int)(ver == 7U), ts );
        } else {
          fd_update_parent_t upd = { .new_parent_slot = r->root, .new_parent_block_id = hash_of( &r->root_dmr ) };
          complete_fec( r, slot, pslt, feck, 1, feck == 3U, &fmr, NULL,
                        (ver == 2U) ? &upd : NULL, (int)(ver == 7U), (int)(ver == 6U), ts );
        }
        break;
      }
      case 4U: {
        fd_repair_blk_notarized( r, slot, &bid );
        break;
      }
      case 5U: {
        if( slot > r->root && slot < r->root + r->slot_max ) {
          fd_repair_slot_meta_t const * m = fd_repair_slot_meta_query( r, slot );
          if( !m || m->final_blk_idx == fd_repair_blk_pool_idx_null( r->blk_pool ) ) {
            fd_repair_blk_finalized( r, slot, &bid, ts );
          }
        }
        break;
      }
      case 6U: {
        fd_repair_blk_parented( r, slot, &bid, pslt, &pid, 1U + (feck % 3U), ts );
        break;
      }
      case 7U: {
        fd_repair_fec_notarized( r, slot, &bid, feck * FD_FEC_SHRED_CNT, &fky, ts );
        break;
      }
      case 8U: {
        fd_repair_fec_evicted( r, slot, feck * FD_FEC_SHRED_CNT, &fky );
        break;
      }
      case 9U: {
        fd_repair_blk_dead( r, slot, (ver & 1U) ? &bid : &mr32_null, feck * FD_FEC_SHRED_CNT );
        break;
      }
      case 10U: {
        fd_repair_slot_invalidated( r, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, ts );
        break;
      }
      case 11U: {
        fd_repair_slot_skipped( r, slot );
        break;
      }
      case 12U: {
        if( ver & 1U ) fd_repair_slot_catchup( r, slot );
        else           fd_repair_missing_fec( r );
        break;
      }
      default: {
        if( (step % 25UL) == 0UL ) {
          ulong next_root = r->root + 1UL + (ulong)fd_rng_uint_roll( rng, 3U );
          fd_repair_slot_meta_t const * rm = fd_repair_slot_meta_query( r, next_root );
          fd_mr32_t next_dmr = mk_mr32( next_root, 100UL );
          if( rm && rm->final_blk_idx != fd_repair_blk_pool_idx_null( r->blk_pool ) ) {
            next_dmr = r->blk_pool[ rm->final_blk_idx ].dmr;
          }
          fd_repair_root_advanced( r, next_root, &next_dmr );
        }
        break;
      }
      }

      /* Drain up to 2 deliverable FECs per step and occasionally pop treaps. */
      fd_repair_out_fec_t out;
      for( int d=0; d<2; d++ ) {
        fd_repair_blk_t * oblk = NULL;
        int need_rserve = 0;
        if( !fd_repair_deliver_pop( r, &out, &oblk, &need_rserve ) ) break;
        FD_TEST( oblk != NULL );
        if( need_rserve ) {
          fd_repair_out_blk_t rblk;
          FD_TEST( fd_repair_fill_rserve_blk( r, oblk, &rblk ) > 0UL );
        }
      }
      if( (step % 7UL) == 0UL ) {
        fd_repair_blk_t * popped = fd_repair_blk_treap_pop( r, (uint)(step % FD_REPAIR_ROLE_CNT) );
        if( popped ) fd_repair_blk_treap_insert( r, popped );
      }
      if( (step % 11UL) == 0UL ) {
        drain_reports( r, &spy );
      }

      check_invariants( r );
    }

    drain_reports( r, &spy );
    fd_repair_fini( r );
    check_invariants( r );
    fd_rng_delete( fd_rng_leave( rng ) );
  }
}

/* SLOT_DEAD with zero block_id after eager completion still
   marks the completed eager block dead, invalidates the slot, removes it from
   treap/deliver_q, and wakes any coexisting By-ID block. */

static void
test_slot_dead_after_eager_completion( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );

  /* Non-window-start slot 1 completes eager (has_dmr == 1), then Replay
     publishes SLOT_DEAD {slot=1, 0} -> must mark dead and invalidate slot. */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
    insert_shred_hdr( r, 1UL, 0UL, 0UL, &root, &m1, 1, 10L );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 11L );

    fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 1UL );
    FD_TEST( eager && eager->has_dmr && !eager->dead );
    FD_TEST( fd_repair_blk_query( r, 1UL, &mr32_null ) == eager );

    /* Coexisting By-ID block on slot 1 with different DMR */
    fd_mr32_t bid = mk_mr32( 1UL, 0xB1UL );
    fd_mr32_t bm0 = mk_mr32( 1UL, 0xB2UL );
    fd_mr_t   bk0 = { .mr32 = bm0 };
    fd_repair_blk_t * byid = fd_repair_blk_notarized( r, 1UL, &bid );
    FD_TEST( byid );
    fd_repair_blk_parented( r, 1UL, &bid, 0UL, &root, 1U, 12L );
    fd_repair_fec_notarized( r, 1UL, &bid, 0U, &bk0, 12L );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &bm0, 0, 13L );

    /* Send SLOT_DEAD {slot=1, 0}: must hit completed eager block. */
    fd_repair_blk_dead( r, 1UL, &mr32_null, 0U );
    FD_TEST( eager->dead );
    FD_TEST( !eager->eager );
    FD_TEST( !eager->in_treap && !eager->in_deliver_q );
    FD_TEST( fd_repair_slot_meta_query( r, 1UL )->invalidated );

    /* Coexisting By-ID block delivers cleanly; dead eager does not. */
    fd_repair_out_fec_t out;
    FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    FD_TEST( out.slot == 1UL && out.is_known == 1 && !memcmp( out.block_id.uc, bid.uc, 32UL ) );
    FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Window-start slot 4 completes eager without UpdateParent (has_dmr == 1,
     init_fec_cnt == 0): SLOT_DEAD {4, 0, 0} must kill it immediately (no future
     UpdateParent can rescue an already-complete block). */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t m4 = mk_mr32( 4UL, 0UL );
    insert_shred_hdr( r, 4UL, 0UL, 0UL, &root, &m4, 1, 10L );
    complete_hdr_fec( r, 4UL, 0UL, &root, 1, &m4, 0, 11L );

    fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 4UL );
    FD_TEST( eager && eager->has_dmr && eager->init_fec_cnt == 0U );

    fd_repair_blk_dead( r, 4UL, &mr32_null, 0U );
    FD_TEST( eager->dead && !eager->in_deliver_q );
    FD_TEST( fd_repair_slot_meta_query( r, 4UL )->invalidated );
    check_invariants( r );
    fd_repair_fini( r );
  }

  /* Window-start slot 4 completes eager with UpdateParent at FEC 1:
     stale prefix SLOT_DEAD {4, 0, 0} (< 32) is still ignored, while
     post-marker SLOT_DEAD {4, 0, 32} kills it. */
  {
    fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
    fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
    complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 1L );
    fd_mr32_t d1 = fd_repair_blk_query_eager( r, 1UL )->dmr;

    fd_mr32_t m40 = mk_mr32( 4UL, 0UL ), m41 = mk_mr32( 4UL, 1UL );
    fd_update_parent_t upd = { .new_parent_slot = 0UL, .new_parent_block_id = hash_of( &root ) };
    complete_hdr_fec( r, 4UL, 1UL, &d1, 0, &m40, 0, 2L );
    complete_fec    ( r, 4UL, 1UL, 1U, 1, 1, &m41, NULL, &upd, 0, 0, 3L );

    fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 4UL );
    FD_TEST( eager && eager->has_dmr && eager->init_fec_cnt == 1U );

    fd_repair_blk_dead( r, 4UL, &mr32_null, 0U );
    FD_TEST( !eager->dead && !fd_repair_slot_meta_query( r, 4UL )->invalidated );

    fd_repair_blk_dead( r, 4UL, &mr32_null, FD_FEC_SHRED_CNT );
    FD_TEST( eager->dead && fd_repair_slot_meta_query( r, 4UL )->invalidated );
    check_invariants( r );
    fd_repair_fini( r );
  }
}

/* Advancing root recursively prunes dead-fork LCRS subtrees
   above new_root (treaps, deliver_q, maps, pools, marker_pool, report_q)
   while leaving new_root's own surviving subtree and unheld orphans intact. */

static void
test_dead_fork_subtree_pruning_on_root_advance( void ) {
  fd_mr32_t root = mk_mr32( 10UL, 0UL );
  fd_repair_t * r = setup_repair( test_mem, 10UL, &root, 1 );

  /* Build tree:
     10 (old_root)
       +-- 11A (ancestor of new_root 12)
       |     +-- 12 (new_root)
       |     |     +-- 13A (surviving child) -> 14A (surviving grandchild)
       |     +-- 13B (dead fork above new_root, By-ID NOTAR in treap)
       |           +-- 15B (dead fork grandchild, By-ID FINAL in treap)
       +-- 11B (dead fork at <= new_root)
             +-- 13C (dead fork above new_root, complete By-ID in deliver_q)
                   +-- 14C (dead fork grandchild, incomplete By-ID in treap) */

  /* 11A -> 12 -> 13A -> 14A (surviving chain) */
  fd_mr32_t m11a = mk_mr32( 11UL, 1UL );
  complete_hdr_fec( r, 11UL, 10UL, &root, 1, &m11a, 0, 1L );
  fd_mr32_t d11a = fd_repair_blk_query_eager( r, 11UL )->dmr;

  fd_mr32_t m12 = mk_mr32( 12UL, 1UL );
  complete_hdr_fec( r, 12UL, 11UL, &d11a, 1, &m12, 0, 2L );
  fd_mr32_t d12 = fd_repair_blk_query_eager( r, 12UL )->dmr;

  fd_mr32_t m13a = mk_mr32( 13UL, 1UL );
  complete_hdr_fec( r, 13UL, 12UL, &d12, 1, &m13a, 0, 3L );
  fd_mr32_t d13a = fd_repair_blk_query_eager( r, 13UL )->dmr;

  fd_mr32_t m14a = mk_mr32( 14UL, 1UL );
  complete_hdr_fec( r, 14UL, 13UL, &d13a, 1, &m14a, 0, 4L );
  fd_mr32_t d14a = fd_repair_blk_query_eager( r, 14UL )->dmr;

  /* 13B -> 15B: dead By-ID fork off 11A, both incomplete and sitting in NOTAR/FINAL treaps. */
  fd_mr32_t id13b = mk_mr32( 13UL, 0xB0UL );
  fd_mr32_t id15b = mk_mr32( 15UL, 0xB0UL );
  fd_repair_blk_t * b13b = fd_repair_blk_notarized( r, 13UL, &id13b );
  fd_repair_blk_t * b15b = fd_repair_blk_finalized( r, 15UL, &id15b, 5L );
  FD_TEST( b13b && b15b );
  fd_repair_blk_parented( r, 13UL, &id13b, 11UL, &d11a,  2U, 6L );
  fd_repair_blk_parented( r, 15UL, &id15b, 13UL, &id13b, 2U, 7L );
  FD_TEST( b13b->in_treap && b15b->in_treap );

  /* 11B -> 13C -> 14C: dead fork off old_root 10, with 13C complete and 14C incomplete. */
  fd_mr32_t id11b = mk_mr32( 11UL, 0xC0UL );
  fd_mr32_t m11b  = mk_mr32( 11UL, 0xC1UL );
  fd_mr_t   k11b  = { .mr32 = m11b };
  fd_repair_blk_t * b11b = fd_repair_blk_notarized( r, 11UL, &id11b );
  FD_TEST( b11b );
  fd_repair_blk_parented( r, 11UL, &id11b, 10UL, &root, 1U, 8L );
  fd_repair_fec_notarized( r, 11UL, &id11b, 0U, &k11b, 8L );
  complete_hdr_fec( r, 11UL, 10UL, &root, 1, &m11b, 0, 9L );

  fd_mr32_t id13c = mk_mr32( 13UL, 0xC0UL );
  fd_mr32_t m13c  = mk_mr32( 13UL, 0xC1UL );
  fd_mr_t   k13c  = { .mr32 = m13c };
  fd_repair_blk_t * b13c = fd_repair_blk_notarized( r, 13UL, &id13c );
  FD_TEST( b13c );
  fd_repair_blk_parented( r, 13UL, &id13c, 11UL, &id11b, 1U, 10L );
  fd_repair_fec_notarized( r, 13UL, &id13c, 0U, &k13c, 10L );
  complete_hdr_fec( r, 13UL, 11UL, &id11b, 1, &m13c, 0, 11L );

  fd_mr32_t id14c = mk_mr32( 14UL, 0xC0UL );
  fd_repair_blk_t * b14c = fd_repair_blk_notarized( r, 14UL, &id14c );
  FD_TEST( b14c );
  fd_repair_blk_parented( r, 14UL, &id14c, 13UL, &id13c, 2U, 12L );

  /* Drain existing completion reports before advancing root. */
  drain_reports( r, NULL );
  check_invariants( r );

  /* Advance root to 12 (d12). */
  fd_repair_root_advanced( r, 12UL, &d12 );
  check_invariants( r );

  /* All 4 dead-fork blocks above new_root (13B, 15B, 13C, 14C) must be gone. */
  FD_TEST( !fd_repair_blk_query( r, 13UL, &id13b ) );
  FD_TEST( !fd_repair_blk_query( r, 15UL, &id15b ) );
  FD_TEST( !fd_repair_blk_query( r, 13UL, &id13c ) );
  FD_TEST( !fd_repair_blk_query( r, 14UL, &id14c ) );
  FD_TEST( fd_repair_treap_pending_cnt( r ) == 0UL );

  /* Surviving blocks: root(12), 13A, 14A = exactly 3 blocks and 2 FECs. */
  FD_TEST( fd_repair_blk_pool_used( r->blk_pool ) == 3UL );
  FD_TEST( fd_repair_fec_pool_used( r->fec_pool ) == 2UL );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 2UL );
  FD_TEST( fd_repair_blk_query( r, 13UL, &d13a ) != NULL );
  FD_TEST( fd_repair_blk_query( r, 14UL, &d14a ) != NULL );

  /* Unreported dead-fork blocks (13B, 15B, 14C) must have pushed report snapshots. */
  report_spy_t spy = { 0 };
  drain_reports( r, &spy );
  FD_TEST( spy.cnt == 3UL );

  /* Surviving subtree 13A -> 14A delivers cleanly. */
  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 13UL && !memcmp( out.block_id.uc, d13a.uc, 32UL ) );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 14UL && !memcmp( out.block_id.uc, d14a.uc, 32UL ) );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* Complete window-start eager block with no BlockHeader and no
   UpdateParent invalidates the slot instead of parking forever. */

static void
test_complete_eager_without_header_invalidates( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Coexisting By-ID block on window-start slot 4 waiting behind eager. */
  fd_mr32_t bid4 = mk_mr32( 4UL, 0x40UL );
  fd_mr32_t bm40 = mk_mr32( 4UL, 0x41UL );
  fd_mr_t   bk40 = { .mr32 = bm40 };
  fd_repair_blk_t * byid = fd_repair_blk_notarized( r, 4UL, &bid4 );
  FD_TEST( byid );
  fd_repair_blk_parented( r, 4UL, &bid4, 0UL, &root, 1U, 1L );
  fd_repair_fec_notarized( r, 4UL, &bid4, 0U, &bk40, 1L );

  /* Eager block on window-start slot 4: FEC 0 has no BlockHeader, FEC 1 has
     slot_complete and no UpdateParent. */
  fd_mr32_t em40 = mk_mr32( 4UL, 0x10UL );
  fd_mr32_t em41 = mk_mr32( 4UL, 0x11UL );
  complete_fec( r, 4UL, 0UL, 0U, 1, 0, &em40, NULL, NULL, 0, 0, 10L );
  FD_TEST( !fd_repair_slot_meta_query( r, 4UL )->invalidated );

  complete_fec( r, 4UL, 0UL, 1U, 1, 1, &em41, NULL, NULL, 0, 0, 11L );

  fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 4UL );
  FD_TEST( eager );
  FD_TEST( fd_repair_slot_meta_query( r, 4UL )->invalidated );
  FD_TEST( !eager->has_dmr && !eager->in_treap && !eager->in_deliver_q );
  FD_TEST( eager->telemetry.cancelled_reason == FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER );

  report_spy_t spy = { 0 };
  drain_reports( r, &spy );
  FD_TEST( spy.cnt == 1UL && spy.last_slot == 4UL &&
           spy.last_reason == FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_INVALID_BLOCK_HEADER );

  /* Coexisting By-ID block completes and delivers cleanly without being held up. */
  complete_hdr_fec( r, 4UL, 0UL, &root, 1, &bm40, 0, 12L );
  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  FD_TEST( out.slot == 4UL && out.is_known == 1 && !memcmp( out.block_id.uc, bid4.uc, 32UL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* Promoting a completed non-by-id (eager) orphan block via promote_role
   must not strand it with needs_repair == 0. */

static void
test_promote_role_keeps_orphan_eager_repairable( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Fill slot 1 with FD_VOTOR_EQVOC_MAX (7) competing By-ID blocks so
     ensure_by_id_parent cannot auto-create slot 1's missing real parent. */
  for( ulong i=0UL; i<FD_VOTOR_EQVOC_MAX; i++ ) {
    fd_mr32_t eq = mk_mr32( 1UL, 100UL + i );
    FD_TEST( fd_repair_blk_notarized( r, 1UL, &eq ) != NULL );
  }

  /* Complete eager block on slot 2 whose parent is missing (slot 1, real_p1). */
  fd_mr32_t real_p1 = mk_mr32( 1UL, 0x99UL );
  fd_mr32_t m2      = mk_mr32( 2UL, 0UL );
  insert_shred_hdr( r, 2UL, 1UL, 1UL, &real_p1, &m2, 1, 10L );
  complete_hdr_fec( r, 2UL, 1UL, &real_p1, 1, &m2, 0, 11L );

  fd_repair_blk_t * b2 = fd_repair_blk_query_eager( r, 2UL );
  FD_TEST( b2 && !b2->is_by_id && b2->has_dmr && b2->parent == fd_repair_blk_pool_idx_null( r->blk_pool ) );
  FD_TEST( fd_repair_blk_needs_repair( r, b2 ) ); /* Needs ORPHAN repair. */

  /* Promote b2 from EAGER -> NOTAR, then NOTAR -> FINAL via Votor. */
  fd_mr32_t dmr2 = b2->dmr;
  fd_repair_blk_notarized( r, 2UL, &dmr2 );
  FD_TEST( b2->role == FD_REPAIR_ROLE_NOTAR );
  FD_TEST( fd_repair_blk_needs_repair( r, b2 ) );
  FD_TEST( b2->in_treap && fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == FD_VOTOR_EQVOC_MAX + 1UL );

  FD_TEST( fd_repair_blk_finalized( r, 2UL, &dmr2, 20L ) == b2 );
  FD_TEST( b2->role == FD_REPAIR_ROLE_FINAL );
  FD_TEST( fd_repair_blk_needs_repair( r, b2 ) );
  FD_TEST( b2->in_treap && fd_repair_treap_ele_cnt( r->treaps[ FD_REPAIR_ROLE_FINAL ] ) == 1UL );

  /* Once real_p1 is finalized and delivered on slot 1, b2 links and delivers. */
  fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
  fd_mr_t   k1 = { .mr32 = m1 };
  FD_TEST( fd_repair_blk_finalized( r, 1UL, &real_p1, 30L ) != NULL );
  fd_repair_blk_parented( r, 1UL, &real_p1, 0UL, &root, 1U, 31L );
  fd_repair_fec_notarized( r, 1UL, &real_p1, 0U, &k1, 31L );
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 32L );

  FD_TEST( !fd_repair_blk_needs_repair( r, b2 ) );
  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.is_finalized );
  check_invariants( r );
  fd_repair_fini( r );
}

/* report_q zero-callback ring buffer: snapshot accuracy after
   prune/reuse, FIFO ordering, and oldest-drop overflow accounting. */

static void
test_report_q_ring_and_overflow( void ) {
  fd_mr32_t root = mk_mr32( 100UL, 0UL );
  fd_repair_t * r = setup_repair( test_mem, 100UL, &root, 1 );

  /* Empty pop returns 0. */
  FD_TEST( !fd_repair_report_pop( r, &test_report_buf ) );
  FD_TEST( r->report_cnt == 0UL && r->report_drop_cnt == 0UL );

  /* Complete a 2-FEC block at slot 101, then immediately prune it via root_advanced
     before popping the report: snapshot must remain 100% self-contained. */
  fd_mr32_t m0 = mk_mr32( 101UL, 0UL ), m1 = mk_mr32( 101UL, 1UL );
  insert_shred_hdr( r, 101UL, 100UL, 100UL, &root, &m0, 0, 1000L );
  complete_hdr_fec( r, 101UL, 100UL, &root, 0, &m0, 0, 1010L );
  complete_fec    ( r, 101UL, 100UL, 1U, 1, 1, &m1, NULL, NULL, 0, 0, 1020L );
  fd_mr32_t d101 = fd_repair_blk_query_eager( r, 101UL )->dmr;

  fd_mr32_t r102 = mk_mr32( 102UL, 0UL );
  fd_repair_root_advanced( r, 102UL, &r102 );
  FD_TEST( fd_repair_blk_pool_used( r->blk_pool ) == 1UL );
  FD_TEST( fd_repair_fec_pool_used( r->fec_pool ) == 0UL );

  FD_TEST( fd_repair_report_pop( r, &test_report_buf ) );
  FD_TEST( test_report_buf.slot == 101UL );
  FD_TEST( test_report_buf.has_dmr && !memcmp( test_report_buf.dmr.uc, d101.uc, 32UL ) );
  FD_TEST( test_report_buf.parent_slot == 100UL && !memcmp( test_report_buf.parent_dmr.uc, root.uc, 32UL ) );
  FD_TEST( test_report_buf.cmpl_fec_cnt == 2U );
  FD_TEST( test_report_buf.fec_cnt == 2UL );
  FD_TEST( test_report_buf.fecs[ 0 ].fec_set_idx == 0U && test_report_buf.fecs[ 0 ].fec_complete );
  FD_TEST( !memcmp( test_report_buf.fecs[ 0 ].mr.uc, m0.uc, 32UL ) );
  FD_TEST( test_report_buf.fecs[ 0 ].first_ts == 1000L && test_report_buf.fecs[ 0 ].cmpl_ts == 1010L );
  FD_TEST( test_report_buf.fecs[ 1 ].fec_set_idx == 32U && test_report_buf.fecs[ 1 ].fec_complete );
  FD_TEST( !memcmp( test_report_buf.fecs[ 1 ].mr.uc, m1.uc, 32UL ) );
  FD_TEST( test_report_buf.telemetry.turbine_shred_cnt == 40U );
  FD_TEST( !fd_repair_report_pop( r, &test_report_buf ) );

  /* Overflow test: push 40 reports without draining (cap == 32 -> 8 oldest dropped). */
  ulong cur_root = 102UL;
  fd_mr32_t cur_dmr = r102;
  for( ulong i=0UL; i<40UL; i++ ) {
    ulong s = cur_root + 1UL;
    fd_mr32_t fm = mk_mr32( s, 0UL );
    complete_hdr_fec( r, s, cur_root, &cur_dmr, 1, &fm, 0, (long)(2000UL + i) );
    fd_mr32_t next_dmr = fd_repair_blk_query_eager( r, s )->dmr;
    fd_repair_root_advanced( r, s, &next_dmr );
    cur_root = s;
    cur_dmr  = next_dmr;
  }

  FD_TEST( r->report_cnt == FD_REPAIR_REPORT_MAX );
  FD_TEST( r->report_drop_cnt == 8UL );
  for( ulong i=0UL; i<FD_REPAIR_REPORT_MAX; i++ ) {
    FD_TEST( fd_repair_report_pop( r, &test_report_buf ) );
    FD_TEST( test_report_buf.slot == 103UL + 8UL + i );
  }
  FD_TEST( !fd_repair_report_pop( r, &test_report_buf ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* marker_pool zero-leak across shared FECs, competing By-ID
   candidates, repeated marker overwrites, leader FEC replacement, and prune. */

static void
test_marker_pool_shared_and_competing_lifetime( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 0UL );

  /* Slot 1 completes so slot 4 (window-start) can switch from parent 1 -> parent 0. */
  fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 1L );
  fd_mr32_t d1 = fd_repair_blk_query_eager( r, 1UL )->dmr;
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 1UL );

  /* Two competing By-ID blocks (A, B) and eager all share FEC 0 (BlockHeader)
     and FEC 1 (UpdateParent) on window-start slot 4. */
  fd_mr32_t idA = mk_mr32( 4UL, 0xA0UL ), idB = mk_mr32( 4UL, 0xB0UL );
  fd_mr32_t f0  = mk_mr32( 4UL, 0UL ),    f1  = mk_mr32( 4UL, 1UL );
  fd_mr_t   k0  = { .mr32 = f0 },         k1  = { .mr32 = f1 };

  FD_TEST( fd_repair_blk_notarized( r, 4UL, &idA ) );
  FD_TEST( fd_repair_blk_notarized( r, 4UL, &idB ) );
  fd_repair_blk_parented( r, 4UL, &idA, 0UL, &root, 2U, 2L );
  fd_repair_blk_parented( r, 4UL, &idB, 0UL, &root, 2U, 2L );
  fd_repair_fec_notarized( r, 4UL, &idA, 0U,  &k0, 2L );
  fd_repair_fec_notarized( r, 4UL, &idA, 32U, &k1, 2L );
  fd_repair_fec_notarized( r, 4UL, &idB, 0U,  &k0, 2L );
  fd_repair_fec_notarized( r, 4UL, &idB, 32U, &k1, 2L );

  /* Insert shred-level UpdateParent first, then fec_complete with UpdateParent:
     must reuse the same marker slot without leaking. */
  insert_shred_hdr( r, 4UL, 1UL, 1UL, &d1, &f0, 0, 3L );
  insert_shred_up ( r, 4UL, 1UL, 1U, 1, 0UL, &root, &f1, 4L );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 2UL ); /* Slot 1 hdr + slot 4 upd */

  fd_update_parent_t upd = { .new_parent_slot = 0UL, .new_parent_block_id = hash_of( &root ) };
  complete_hdr_fec( r, 4UL, 1UL, &d1, 0, &f0, 0, 5L );
  complete_fec    ( r, 4UL, 1UL, 1U, 1, 1, &f1, NULL, &upd, 0, 0, 6L );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 3UL ); /* Slot 1 hdr + slot 4 hdr + slot 4 upd */
  check_invariants( r );

  /* Finalize A (pruning B and eager): shared FECs and their markers must survive for A. */
  FD_TEST( fd_repair_blk_finalized( r, 4UL, &idA, 7L ) != NULL );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 3UL );
  check_invariants( r );

  /* Leader FEC replacement on slot 5: replacing FEC 0 with a new Merkle root
     must release the old FEC's BlockHeader marker cleanly. */
  fd_mr32_t old5 = mk_mr32( 5UL, 0UL ), new5 = mk_mr32( 5UL, 1UL );
  complete_hdr_fec( r, 5UL, 0UL, &root, 0, &old5, 1, 8L );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 4UL );
  complete_hdr_fec( r, 5UL, 0UL, &root, 1, &new5, 1, 9L );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 4UL );
  check_invariants( r );

  /* Advance root past everything -> 0 markers leaked. */
  fd_mr32_t root6 = mk_mr32( 6UL, 0UL );
  fd_repair_root_advanced( r, 6UL, &root6 );
  FD_TEST( fd_repair_fec_pool_used( r->fec_pool ) == 0UL );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 0UL );
  check_invariants( r );

  /* Non-window-start slots never allocate UpdateParent markers. */
  fd_mr32_t m70 = mk_mr32( 7UL, 0UL ), m71 = mk_mr32( 7UL, 1UL );
  insert_shred_hdr( r, 7UL, 6UL, 6UL, &root6, &m70, 0, 20L );
  insert_shred_up ( r, 7UL, 6UL, 1U, 1, 6UL, &root6, &m71, 21L );
  FD_TEST( fd_repair_marker_pool_used( r->marker_pool ) == 0UL );

  /* Flooding window-start slots with UpdateParent markers must
     stop at the header reserve (free <= blk_max), leaving room for BlockHeaders. */
  ulong flood_fp = fd_repair_footprint( 16UL, 64UL, 64UL );
  FD_TEST( flood_fp <= sizeof(scratch_mem) );
  fd_repair_t * rf = fd_repair_join( fd_repair_new( scratch_mem, 16UL, 64UL, 64UL, 0xBEEFUL ) );
  fd_repair_init( rf, 0UL, &root, 1 );
  ulong m_max = fd_repair_marker_pool_max( rf->marker_pool );
  FD_TEST( m_max >= 4UL * rf->blk_max );

  for( uint k=1U; k<64U; k++ ) {
    fd_mr32_t fm = mk_mr32( 4000UL, k );
    insert_shred_up( rf, 4UL, 0UL, k, 1, 0UL, &root, &fm, (long)(100U + k) );
  }
  FD_TEST( fd_repair_marker_pool_free( rf->marker_pool ) > rf->blk_max );

  /* Drain marker_pool down to free == blk_max: UpdateParent must refuse further
     allocations while BlockHeader still succeeds from the reserve. */
  uint  held_markers[ 1024 ];
  ulong held_cnt = 0UL;
  while( fd_repair_marker_pool_free( rf->marker_pool ) > rf->blk_max ) {
    held_markers[ held_cnt++ ] = (uint)fd_repair_marker_pool_idx_acquire( rf->marker_pool );
  }
  FD_TEST( fd_repair_marker_pool_free( rf->marker_pool ) == rf->blk_max );

  fd_mr32_t f8_1 = mk_mr32( 8000UL, 1UL );
  fd_mr_t   k8_1 = { .mr32 = f8_1 };
  fd_mr32_t id8  = mk_mr32( 8UL, 0x80UL );
  FD_TEST( fd_repair_blk_notarized( rf, 8UL, &id8 ) );
  fd_repair_blk_parented( rf, 8UL, &id8, 0UL, &root, 2U, 200L );
  fd_repair_fec_notarized( rf, 8UL, &id8, 32U, &k8_1, 200L );
  insert_shred_up( rf, 8UL, 0UL, 1U, 1, 0UL, &root, &f8_1, 201L );
  FD_TEST( fd_repair_marker_pool_free( rf->marker_pool ) == rf->blk_max );

  /* fd_repair_fec_complete with an UpdateParent at the reserve must leave the FEC
     incomplete (retried below once markers free up). */
  fd_update_parent_t upd8 = { .new_parent_slot = 0UL, .new_parent_block_id = hash_of( &root ) };
  FD_TEST( complete_fec( rf, 8UL, 0UL, 1U, 1, 1, &f8_1, NULL, &upd8, 0, 0, 202L ) == NULL );
  FD_TEST( !fd_repair_fec_query( rf, 8UL, 32U, &k8_1 )->fec_complete );
  FD_TEST( fd_repair_marker_pool_free( rf->marker_pool ) == rf->blk_max );

  fd_mr32_t id5 = mk_mr32( 5UL, 0x50UL ), f5_0 = mk_mr32( 5UL, 0UL );
  fd_mr_t   k5_0 = { .mr32 = f5_0 };
  fd_repair_blk_t * b5 = fd_repair_blk_notarized( rf, 5UL, &id5 );
  FD_TEST( b5 );
  fd_repair_blk_parented( rf, 5UL, &id5, 0UL, &root, 1U, 202L );
  fd_repair_fec_notarized( rf, 5UL, &id5, 0U, &k5_0, 202L );
  FD_TEST( complete_hdr_fec( rf, 5UL, 0UL, &root, 1, &f5_0, 0, 203L ) != NULL );
  FD_TEST( !b5->hard_dead && b5->completed_fec_cnt == 1U );

  /* Even if marker_pool is 100% exhausted (free == 0),
     fd_repair_fec_complete with a BlockHeader must fail non-fatally (return NULL,
     leave fec_complete == 0, never hard_kill the By-ID block), and succeed once
     markers free up. */
  while( fd_repair_marker_pool_free( rf->marker_pool ) > 0UL ) {
    held_markers[ held_cnt++ ] = (uint)fd_repair_marker_pool_idx_acquire( rf->marker_pool );
  }
  FD_TEST( fd_repair_marker_pool_free( rf->marker_pool ) == 0UL );

  fd_mr32_t id6 = mk_mr32( 6UL, 0x60UL ), f6_0 = mk_mr32( 6UL, 0UL );
  fd_mr_t   k6_0 = { .mr32 = f6_0 };
  fd_repair_blk_t * b6 = fd_repair_blk_notarized( rf, 6UL, &id6 );
  FD_TEST( b6 );
  fd_repair_blk_parented( rf, 6UL, &id6, 0UL, &root, 1U, 210L );
  fd_repair_fec_notarized( rf, 6UL, &id6, 0U, &k6_0, 210L );
  FD_TEST( complete_hdr_fec( rf, 6UL, 0UL, &root, 1, &f6_0, 0, 211L ) == NULL );
  FD_TEST( !b6->hard_dead && b6->completed_fec_cnt == 0U );
  FD_TEST( !fd_repair_fec_query( rf, 6UL, 0U, &k6_0 )->fec_complete );

  for( ulong i=0UL; i<held_cnt; i++ ) {
    fd_repair_marker_pool_idx_release( rf->marker_pool, held_markers[ i ] );
  }
  FD_TEST( complete_hdr_fec( rf, 6UL, 0UL, &root, 1, &f6_0, 0, 212L ) != NULL );
  FD_TEST( !b6->hard_dead && b6->completed_fec_cnt == 1U );

  fd_repair_fec_t * f8 = complete_fec( rf, 8UL, 0UL, 1U, 1, 1, &f8_1, NULL, &upd8, 0, 0, 213L );
  FD_TEST( f8 && f8->fec_complete && f8->is_update_parent );
  check_invariants( rf );
  fd_repair_fini( rf );

  check_invariants( r );
  fd_repair_fini( r );
}

/* is_catchup flag transitions and cert_hints lifecycle. */

static void
test_is_catchup_and_cert_hints( void ) {
  fd_mr32_t root = mk_mr32( 100UL, 0UL );
  fd_repair_t * r = setup_repair( test_mem, 100UL, &root, 1 );

  /* fd_repair_slot_catchup creates [101, 104) with is_catchup == 1 and eager_ts == 0. */
  fd_repair_slot_catchup( r, 104UL );
  fd_repair_blk_t * c101 = fd_repair_blk_query_eager( r, 101UL );
  fd_repair_blk_t * c102 = fd_repair_blk_query_eager( r, 102UL );
  fd_repair_blk_t * c103 = fd_repair_blk_query_eager( r, 103UL );
  FD_TEST( c101 && c101->is_catchup && c101->eager_ts == 0L );
  FD_TEST( c102 && c102->is_catchup && c102->eager_ts == 0L );
  FD_TEST( c103 && c103->is_catchup && c103->eager_ts == 0L );
  FD_TEST( !fd_repair_blk_query_eager( r, 104UL ) );

  /* Repair shred (is_repair == 1) on c101 must keep is_catchup == 1 and eager_ts == 0L. */
  fd_mr32_t m101 = mk_mr32( 101UL, 0UL );
  insert_shred_hdr_repair( r, 101UL, 100UL, 100UL, &root, &m101, 0, 5L );
  FD_TEST( c101->is_catchup == 1U && c101->eager_ts == 0L );

  /* Repair-only fec_complete (turbine_cnt == 0) preserves is_catchup == 1 and eager_ts == 0L. */
  fd_fec_complete_t cmpl[1];
  memset( cmpl, 0, sizeof(cmpl) );
  memcpy( cmpl->merkle_root.uc, m101.uc, sizeof(fd_mr32_t) );
  cmpl->last_shred_hdr.variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 6U );
  cmpl->last_shred_hdr.slot            = 101UL;
  cmpl->last_shred_hdr.idx             = 31U;
  cmpl->last_shred_hdr.fec_set_idx     = 0U;
  cmpl->last_shred_hdr.data.parent_off = 1U;
  cmpl->last_shred_hdr.data.flags      = FD_SHRED_DATA_FLAG_DATA_COMPLETE;
  cmpl->is_block_header                = 1;
  cmpl->block_marker.block_header      = (fd_block_header_t){ .parent_slot = 100UL, .parent_block_id = hash_of( &root ) };
  cmpl->repair_shred_cnt               = 32UL;
  cmpl->data_shred_rcvd                = 0xFFFFFFFFU;
  cmpl->repair_data_rcvd               = 0xFFFFFFFFU;
  FD_TEST( fd_repair_fec_complete( r, cmpl, 0, 0, 10L ) );
  FD_TEST( c101->is_catchup == 1U && c101->eager_ts == 0L );

  /* Turbine shred (is_repair == 0) on c102 clears is_catchup = 0 and sets eager_ts. */
  fd_mr32_t m102 = mk_mr32( 102UL, 0UL );
  insert_shred_hdr( r, 102UL, 100UL, 100UL, &root, &m102, 0, 20L );
  FD_TEST( c102->is_catchup == 0U && c102->eager_ts == 20L );

  /* fec_complete with turbine_cnt > 0 on c103 clears is_catchup = 0. */
  fd_mr32_t m103 = mk_mr32( 103UL, 0UL );
  complete_hdr_fec( r, 103UL, 100UL, &root, 0, &m103, 0, 30L );
  FD_TEST( c103->is_catchup == 0U );

  /* Normal Turbine block (not from catchup) starts with is_catchup == 0. */
  fd_mr32_t m105 = mk_mr32( 105UL, 0UL );
  insert_shred_hdr( r, 105UL, 100UL, 100UL, &root, &m105, 0, 40L );
  fd_repair_blk_t * b105 = fd_repair_blk_query_eager( r, 105UL );
  FD_TEST( b105 && !b105->is_catchup );

  /* cert_hints zeroed on acquire, set/clamped/replaced via fd_repair_blk_set_hints,
     and re-zeroed after prune + pool reuse. */
  fd_mr32_t bid = mk_mr32( 106UL, 1UL );
  fd_repair_blk_t * b106 = fd_repair_blk_notarized( r, 106UL, &bid );
  FD_TEST( b106 && b106->hint_epoch == 0UL && b106->hint_cnt == 0U );

  uint many_peers[ 12 ] = { 10U, 20U, 30U, 40U, 50U, 60U, 70U, 80U, 90U, 100U, 110U, 120U };
  fd_repair_blk_set_hints( b106, 7UL, many_peers, 12UL );
  FD_TEST( b106->hint_epoch == 7UL && b106->hint_cnt == FD_REPAIR_HINT_MAX );
  for( ulong i=0UL; i<FD_REPAIR_HINT_MAX; i++ ) {
    FD_TEST( b106->hint_peers[ i ] == many_peers[ i ] );
  }

  uint two_peers[ 2 ] = { 42U, 99U };
  fd_repair_blk_set_hints( b106, 8UL, two_peers, 2UL );
  FD_TEST( b106->hint_epoch == 8UL && b106->hint_cnt == 2U );
  FD_TEST( b106->hint_peers[ 0 ] == 42U && b106->hint_peers[ 1 ] == 99U );

  /* Prune b106 via slot_skipped, then re-acquire the same blk_pool slot: hints must be zeroed. */
  uint idx106 = (uint)fd_repair_blk_pool_idx( r->blk_pool, b106 );
  fd_repair_slot_skipped( r, 106UL );
  fd_mr32_t bid107 = mk_mr32( 107UL, 1UL );
  fd_repair_blk_t * b107 = fd_repair_blk_notarized( r, 107UL, &bid107 );
  FD_TEST( b107 && (uint)fd_repair_blk_pool_idx( r->blk_pool, b107 ) == idx106 );
  FD_TEST( b107->hint_epoch == 0UL && b107->hint_cnt == 0U );

  check_invariants( r );
  fd_repair_fini( r );
}

/* A fully buffered orphan keeps needing repair while its ORPHAN timer
   is queued, and stops once its ancestry is known. */

static void
test_buffered_orphan_keeps_orphan_timer( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t m1   = mk_mr32( 1UL, 0UL );
  fd_mr32_t m2   = mk_mr32( 2UL, 0UL );
  fd_mr32_t d1   = compute_ref_dmr( 0UL, &root, &m1, 1U );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  /* Slot 2 completes while its parent (slot 1, d1) has no known
     ancestry. */
  insert_shred_hdr( r, 2UL, 1UL, 1UL, &d1, &m2, 1, 10L );
  complete_hdr_fec( r, 2UL, 1UL, &d1, 1, &m2, 0, 11L );
  fd_repair_blk_t * b2 = fd_repair_blk_query_eager( r, 2UL );
  FD_TEST( b2 && b2->has_dmr && b2->buff_fec_cnt == b2->cmpl_fec_cnt );
  FD_TEST( b2->parent == fd_repair_blk_pool_idx_null( r->blk_pool ) );
  FD_TEST( fd_repair_blk_needs_repair( r, b2 ) );

  /* A queued ORPHAN timer does not cancel the need for orphan repair,
     so the block can be re-queued for discovery. */
  b2->orphan_req = 1;
  FD_TEST( fd_repair_blk_needs_repair( r, b2 ) );
  while( fd_repair_blk_treap_pop( r, FD_REPAIR_ROLE_EAGER ) ) {}
  FD_TEST( !b2->in_treap );
  FD_TEST( fd_repair_blk_treap_insert( r, b2 ) );
  FD_TEST( b2->in_treap && b2->orphan_req );
  check_invariants( r );

  /* Slot 1 completes and links to the root: slot 2 is no longer an
     orphan. */
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 12L );
  FD_TEST( b2->parent != fd_repair_blk_pool_idx_null( r->blk_pool ) );
  FD_TEST( !fd_repair_blk_needs_repair( r, b2 ) );

  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* MISSING_FEC redelivers a dead ancestor so Replay can rebuild the
   chain below it, but never redelivers a dead block as the target. */

static void
test_missing_fec_redelivers_dead_ancestor( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  fd_mr32_t m1 = mk_mr32( 1UL, 0UL );
  complete_hdr_fec( r, 1UL, 0UL, &root, 1, &m1, 0, 10L );
  fd_repair_blk_t * b1 = fd_repair_blk_query_eager( r, 1UL );
  FD_TEST( b1 && b1->has_dmr );
  fd_mr32_t d1 = b1->dmr;

  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && out.slot_complete );

  /* Slot 2 FEC 0 is queued, then slot 1 dies after full delivery. */
  fd_mr32_t m20 = mk_mr32( 2UL, 0UL ), m21 = mk_mr32( 2UL, 1UL );
  complete_hdr_fec( r, 2UL, 1UL, &d1, 0, &m20, 0, 11L );
  fd_repair_blk_t * b2 = fd_repair_blk_query_eager( r, 2UL );
  FD_TEST( b2 && b2->in_deliver_q );
  fd_repair_blk_dead( r, 1UL, &mr32_null, 0U );
  FD_TEST( b1->dead && b1->dead_fec_idx == UINT_MAX && !b1->in_deliver_q );

  /* The ancestry walk passes through dead slot 1 and redelivers it
     ahead of slot 2. */
  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 0 );
  FD_TEST( b1->reconsuming && b2->reconsuming );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL && out.slot_complete );
  FD_TEST( b1->dead && !b1->reconsuming );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 2UL && out.fec_set_idx == 0U );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );

  /* Arm another reconsume, trigger it with FEC 1 of slot 2, then kill
     slot 2 mid-reconsume: slot 1 is redelivered, slot 2 is not. */
  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 1 );
  complete_fec( r, 2UL, 1UL, 1U, 1, 1, &m21, NULL, NULL, 0, 0, 12L );
  FD_TEST( r->reconsume == 0 );
  FD_TEST( b1->reconsuming && b2->reconsuming );
  fd_repair_blk_dead( r, 2UL, &mr32_null, 0U );
  FD_TEST( b2->dead && !b2->reconsuming && b2->dead_fec_idx == UINT_MAX );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) && out.slot == 1UL );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );

  /* With an empty deliver_q the reconsume stays armed. */
  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 1 && !b1->reconsuming && !b2->reconsuming );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );

  /* Finalizing dead slot 1 queues its is_finalized redelivery.  A dead
     block at the head of the walk is not reconsumed. */
  FD_TEST( fd_repair_blk_finalized( r, 1UL, &d1, 13L ) == b1 );
  FD_TEST( b1->in_deliver_q );
  fd_repair_missing_fec( r );
  FD_TEST( r->reconsume == 1 && !b1->reconsuming && b1->delivered_all );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  FD_TEST( out.slot == 1UL && out.slot_complete && out.is_finalized );
  FD_TEST( r->reconsume == 1 && !b1->reconsuming );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* A window-start eager block whose prefix Replay already consumed and
   marked dead completes without an UpdateParent: the block is dead and
   is not merged into the By-ID block Replay switched to. */

static void
test_unrescued_dead_prefix_dies_on_completion( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t f0   = mk_mr32( 4UL, 0UL );
  fd_mr32_t f1   = mk_mr32( 4UL, 1UL );
  fd_mr_t   k0   = { .mr32 = f0 };
  fd_mr_t   k1   = { .mr32 = f1 };
  fd_mr32_t dmr4 = compute_ref_dmr( 0UL, &root, (fd_mr32_t[]){ f0, f1 }, 2U );
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );

  fd_repair_blk_t * notar = fd_repair_blk_notarized( r, 4UL, &dmr4 );
  FD_TEST( notar );
  fd_repair_blk_parented( r, 4UL, &dmr4, 0UL, &root, 2U, 10L );
  FD_TEST( fd_repair_fec_notarized( r, 4UL, &dmr4, 0U,               &k0, 10L ) );
  FD_TEST( fd_repair_fec_notarized( r, 4UL, &dmr4, FD_FEC_SHRED_CNT, &k1, 10L ) );

  /* Replay opens {4, 0} with FEC 0 of the eager block. */
  insert_shred_hdr( r, 4UL, 0UL, 0UL, &root, &f0, 0, 11L );
  complete_hdr_fec( r, 4UL, 0UL, &root, 0, &f0, 0, 12L );
  fd_repair_blk_t * eager = fd_repair_blk_query_eager( r, 4UL );
  FD_TEST( eager && eager != notar );

  fd_repair_out_fec_t out;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  FD_TEST( out.slot == 4UL && out.fec_set_idx == 0U && out.is_known == 0 && out.votor_repaired == 0 );
  FD_TEST( eager->delivered_any );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );

  /* Prefix SLOT_DEAD holds the eager stream and wakes the By-ID block. */
  fd_repair_blk_dead( r, 4UL, &mr32_null, 0U );
  FD_TEST( !eager->dead && eager->dead_fec_idx == 0U );
  FD_TEST( !fd_repair_slot_meta_query( r, 4UL )->invalidated );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  FD_TEST( out.slot == 4UL && out.fec_set_idx == 0U && out.is_known == 1 && out.votor_repaired == 1 );

  /* The last FEC set arrives without UpdateParent. */
  complete_fec( r, 4UL, 0UL, 1U, 1, 1, &f1, NULL, NULL, 0, 0, 13L );
  FD_TEST( fd_repair_blk_query_eager( r, 4UL ) == eager );
  FD_TEST( eager->dead && !eager->has_dmr && eager->dead_fec_idx == UINT_MAX );
  FD_TEST( !eager->in_treap && !eager->in_deliver_q );
  FD_TEST( fd_repair_slot_meta_query( r, 4UL )->invalidated );
  FD_TEST( fd_repair_blk_query( r, 4UL, &dmr4 ) == notar && notar->is_by_id );

  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  FD_TEST( out.slot == 4UL && out.fec_set_idx == FD_FEC_SHRED_CNT && out.is_known == 1 && out.slot_complete );
  FD_TEST( !memcmp( out.block_id.uc, dmr4.uc, 32UL ) );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, NULL ) );
  check_invariants( r );
  fd_repair_fini( r );
}

/* A SLOT_COMPLETE flag on a FEC set before the last one of a By-ID
   block does not end the block: the verified FEC set count decides. */

static void
test_by_id_early_slot_complete_flag( void ) {
  fd_mr32_t root = mk_mr32( 0UL, 0xEEUL );
  fd_mr32_t id1  = mk_mr32( 1UL, 0x10UL );
  fd_mr32_t f0   = mk_mr32( 1UL, 0UL );
  fd_mr32_t f1   = mk_mr32( 1UL, 1UL );
  fd_mr_t   k0   = { .mr32 = f0 };
  fd_mr_t   k1   = { .mr32 = f1 };
  fd_repair_t * r = setup_repair( test_mem, 0UL, &root, 1 );
  fd_repair_slot_invalidated( r, 1UL, 1, 0L );

  fd_repair_blk_t * b1 = fd_repair_blk_notarized( r, 1UL, &id1 );
  FD_TEST( b1 );
  fd_repair_blk_parented( r, 1UL, &id1, 0UL, &root, 2U, 1L );
  FD_TEST( fd_repair_fec_notarized( r, 1UL, &id1, 0U, &k0, 1L ) );

  /* FEC 0 of 2 carries SLOT_COMPLETE. */
  fd_repair_fec_t * fec0 = complete_hdr_fec( r, 1UL, 0UL, &root, 1, &f0, 0, 2L );
  FD_TEST( fec0 && fec0->slot_complete );

  fd_repair_out_fec_t out;
  int need_rserve = 0;
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
  FD_TEST( out.slot == 1UL && out.fec_set_idx == 0U && !out.slot_complete && !need_rserve );
  FD_TEST( out.is_known == 1 && out.votor_repaired == 1 );
  FD_TEST( out.highest_fec_complete_slot == 1UL );
  FD_TEST( b1->delivered_any && !b1->delivered_all );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );

  FD_TEST( fd_repair_fec_notarized( r, 1UL, &id1, FD_FEC_SHRED_CNT, &k1, 3L ) );
  complete_fec( r, 1UL, 0UL, 1U, 1, 1, &f1, NULL, NULL, 0, 0, 4L );
  FD_TEST( fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
  FD_TEST( out.slot == 1UL && out.fec_set_idx == FD_FEC_SHRED_CNT && out.slot_complete && need_rserve );
  FD_TEST( b1->delivered_all );
  FD_TEST( !fd_repair_deliver_pop( r, &out, NULL, &need_rserve ) );
  check_invariants( r );
  fd_repair_fini( r );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_lifecycle_and_sizing();
  test_non_mutating_queries_and_window_bounds();
  test_roles_treaps_and_equivocation();
  test_parent_inheritance_order_independence();
  test_deliver_q_unlink_on_prune();
  test_post_delivery_finalized_redelivery_and_hard_fork();
  test_leader_fast_path_and_promotion();
  test_honest_coexistence_and_bidirectional_dedup();
  test_missing_fec_lcrs_reconsume();
  test_update_parent_turbine_and_by_id_flh();
  test_genesis_and_legacy_snapshot_wildcard();
  test_hdr_only_fec_complete_dmr_rserve_and_eviction();
  test_exhaustive_permutations_and_byzantine_stress();
  test_slot_dead_after_eager_completion();
  test_dead_fork_subtree_pruning_on_root_advance();
  test_complete_eager_without_header_invalidates();
  test_promote_role_keeps_orphan_eager_repairable();
  test_report_q_ring_and_overflow();
  test_marker_pool_shared_and_competing_lifetime();
  test_is_catchup_and_cert_hints();
  test_buffered_orphan_keeps_orphan_timer();
  test_missing_fec_redelivers_dead_ancestor();
  test_unrescued_dead_prefix_dies_on_completion();
  test_by_id_early_slot_complete_flag();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
