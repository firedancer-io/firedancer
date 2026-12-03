#include "fd_slot_params.h"
#include "fd_bank.h"
#include "../features/fd_features.h"
#include "sysvar/fd_sysvar_epoch_schedule.h"
#include "../genesis/fd_genesis_parse.h"
#include <string.h>

#define SLOTS_PER_EPOCH (32UL)

static fd_slot_params_t const HIST_400MS = { 400000000UL,  78892314.984 };
static fd_slot_params_t const HIST_350MS = { 350000000UL,  90162645.696 };
static fd_slot_params_t const HIST_300MS = { 300000000UL, 105189753.312 };
static fd_slot_params_t const HIST_250MS = { 250000000UL, 126227703.974 };

static fd_epoch_schedule_t
test_epoch_schedule( void ) {
  fd_epoch_schedule_t s;
  memset( &s, 0, sizeof(s) );
  s.slots_per_epoch             = SLOTS_PER_EPOCH;
  s.leader_schedule_slot_offset = SLOTS_PER_EPOCH;
  s.warmup                      = 0;
  s.first_normal_epoch          = 0UL;
  s.first_normal_slot           = 0UL;
  return s;
}

static fd_features_t
no_features( void ) {
  fd_features_t f;
  memset( &f, 0xFF, sizeof(f) );
  return f;
}

static int
params_eq( fd_slot_params_t a, fd_slot_params_t b ) {
  return a.ns_per_slot==b.ns_per_slot && a.slots_per_year==b.slots_per_year;
}

static fd_bank_t range_bank[1];

static ulong
range_ns( fd_slot_params_t            d,
          fd_features_t const *       f,
          fd_epoch_schedule_t const * es,
          ulong                       start_slot,
          ulong                       end_slot ) {
  range_bank->f.slot_params_default = d;
  range_bank->f.features            = *f;
  range_bank->f.epoch_schedule      = *es;
  return fd_slot_params_slot_range_duration_ns( range_bank, start_slot, end_slot );
}

static double
range_years( fd_slot_params_t            d,
             fd_features_t const *       f,
             fd_epoch_schedule_t const * es,
             ulong                       start_slot,
             ulong                       end_slot ) {
  range_bank->f.slot_params_default = d;
  range_bank->f.features            = *f;
  range_bank->f.epoch_schedule      = *es;
  return fd_slot_params_slot_range_duration_years( range_bank, start_slot, end_slot );
}

#define EXPECT_TIMING( feat, es, slot, exp ) \
  FD_TEST( params_eq( fd_slot_params_lookup( HIST_400MS, (feat), (es), (slot) ), (exp) ) )

static void
test_default_only( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  EXPECT_TIMING( &f, &es, 0UL,    HIST_400MS );
  EXPECT_TIMING( &f, &es, 1000UL, HIST_400MS );
}

static void
test_in_order_activation( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  f.reduce_slot_time_to_350ms = 1UL;  /* epoch 0 -> effective slot 32 */
  f.reduce_slot_time_to_300ms = 33UL; /* epoch 1 -> effective slot 64 */
  f.reduce_slot_time_to_250ms = 65UL; /* epoch 2 -> effective slot 96 */
  f.reduce_slot_time_to_200ms = 97UL; /* epoch 3 -> effective slot 128 */

  EXPECT_TIMING( &f, &es, 31UL,  HIST_400MS );
  EXPECT_TIMING( &f, &es, 32UL,  HIST_350MS );
  EXPECT_TIMING( &f, &es, 63UL,  HIST_350MS );
  EXPECT_TIMING( &f, &es, 64UL,  HIST_300MS );
  EXPECT_TIMING( &f, &es, 96UL,  HIST_250MS );
  EXPECT_TIMING( &f, &es, 200UL, FD_SLOT_PARAMS_200MS );
}

static void
test_out_of_order_normalization( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  f.reduce_slot_time_to_200ms = 1UL;
  f.reduce_slot_time_to_350ms = SLOTS_PER_EPOCH+1UL;

  EXPECT_TIMING( &f, &es, 31UL, HIST_400MS );
  EXPECT_TIMING( &f, &es, 32UL, FD_SLOT_PARAMS_200MS );
  EXPECT_TIMING( &f, &es, 64UL, FD_SLOT_PARAMS_200MS );
}

static void
test_out_of_order_range( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  f.reduce_slot_time_to_200ms = 1UL;
  f.reduce_slot_time_to_350ms = 33UL;

  FD_TEST( range_ns( HIST_400MS, &f, &es,  0UL, 160UL )==(uint128)32UL*HIST_400MS.ns_per_slot + (uint128)128UL*FD_SLOT_PARAMS_200MS.ns_per_slot );
  FD_TEST( range_ns( HIST_400MS, &f, &es, 40UL, 100UL )==(uint128)60UL*FD_SLOT_PARAMS_200MS.ns_per_slot );

  FD_TEST( range_years( HIST_400MS, &f, &es, 32UL,  66UL )==(double)34UL/FD_SLOT_PARAMS_200MS.slots_per_year );
  FD_TEST( range_years( HIST_400MS, &f, &es,  0UL,  66UL )==(double)32UL/HIST_400MS.slots_per_year + (double)34UL/FD_SLOT_PARAMS_200MS.slots_per_year );
  FD_TEST( range_years( HIST_400MS, &f, &es, 40UL, 100UL )==(double)60UL/FD_SLOT_PARAMS_200MS.slots_per_year );
  FD_TEST( range_years( HIST_400MS, &f, &es, 32UL,  64UL )==(double)32UL/FD_SLOT_PARAMS_200MS.slots_per_year );
  FD_TEST( range_years( HIST_400MS, &f, &es,  0UL,  32UL )==(double)32UL/HIST_400MS.slots_per_year );
}

static void
test_out_of_order_all_gates( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  f.reduce_slot_time_to_300ms = 1UL;
  f.reduce_slot_time_to_350ms = 33UL;
  f.reduce_slot_time_to_200ms = 65UL;
  f.reduce_slot_time_to_250ms = 97UL;

  EXPECT_TIMING( &f, &es,  31UL, HIST_400MS );
  EXPECT_TIMING( &f, &es,  32UL, HIST_300MS );
  EXPECT_TIMING( &f, &es,  64UL, HIST_300MS );
  EXPECT_TIMING( &f, &es,  95UL, HIST_300MS );
  EXPECT_TIMING( &f, &es,  96UL, FD_SLOT_PARAMS_200MS );
  EXPECT_TIMING( &f, &es, 128UL, FD_SLOT_PARAMS_200MS );
  EXPECT_TIMING( &f, &es, 200UL, FD_SLOT_PARAMS_200MS );

  FD_TEST( range_ns( HIST_400MS, &f, &es, 0UL, 160UL )
           ==(uint128)32UL*HIST_400MS.ns_per_slot + (uint128)64UL*HIST_300MS.ns_per_slot + (uint128)64UL*FD_SLOT_PARAMS_200MS.ns_per_slot );
  FD_TEST( range_years( HIST_400MS, &f, &es, 0UL, 160UL )
           ==(double)32UL/HIST_400MS.slots_per_year + (double)64UL/HIST_300MS.slots_per_year + (double)64UL/FD_SLOT_PARAMS_200MS.slots_per_year );
}

static void
test_range_integration( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();
  fd_features_t       f  = no_features();
  f.reduce_slot_time_to_350ms = 1UL;
  f.reduce_slot_time_to_300ms = 33UL;
  f.reduce_slot_time_to_250ms = 65UL;
  f.reduce_slot_time_to_200ms = 97UL;

  uint128 exp_ns = (uint128)SLOTS_PER_EPOCH*HIST_400MS.ns_per_slot
                 + (uint128)SLOTS_PER_EPOCH*HIST_350MS.ns_per_slot
                 + (uint128)SLOTS_PER_EPOCH*HIST_300MS.ns_per_slot
                 + (uint128)SLOTS_PER_EPOCH*HIST_250MS.ns_per_slot
                 + (uint128)SLOTS_PER_EPOCH*FD_SLOT_PARAMS_200MS.ns_per_slot;
  FD_TEST( range_ns( HIST_400MS, &f, &es, 0UL, SLOTS_PER_EPOCH*5UL )==exp_ns );

  double exp_years = (double)SLOTS_PER_EPOCH/HIST_400MS.slots_per_year
                   + (double)SLOTS_PER_EPOCH/HIST_350MS.slots_per_year
                   + (double)SLOTS_PER_EPOCH/HIST_300MS.slots_per_year
                   + (double)SLOTS_PER_EPOCH/HIST_250MS.slots_per_year
                   + (double)SLOTS_PER_EPOCH/FD_SLOT_PARAMS_200MS.slots_per_year;
  FD_TEST( range_years( HIST_400MS, &f, &es, 0UL, SLOTS_PER_EPOCH*5UL )==exp_years );

  FD_TEST( range_ns( HIST_400MS, &f, &es, 5UL, 4UL )==(uint128)0 );
  FD_TEST( range_years( HIST_400MS, &f, &es, 5UL, 5UL )==0.0 );

  fd_features_t f0 = no_features();
  FD_TEST( range_ns( HIST_400MS, &f0, &es, 0UL, 100UL )==(uint128)100UL*HIST_400MS.ns_per_slot );
  FD_TEST( range_years( HIST_400MS, &f0, &es, 0UL, 100UL )==(double)100UL/HIST_400MS.slots_per_year );
}

static void
test_genesis_and_reduction_check( void ) {
  fd_epoch_schedule_t es = test_epoch_schedule();

  static uchar genesis_mem[ 4096 ] __attribute__((aligned(64)));
  FD_TEST( fd_genesis_footprint( 0UL )<=sizeof(genesis_mem) );
  fd_genesis_t * genesis = fd_genesis_new( genesis_mem, 0UL );
  FD_TEST( genesis );
  genesis->poh.ticks_per_slot   = 64UL;
  genesis->poh.tick_duration_ns = 4687500UL;
  fd_slot_params_t genesis_300 = fd_slot_params_from_genesis( genesis );
  FD_TEST( params_eq( genesis_300, HIST_300MS ) );

  fd_features_t f_350 = no_features();
  f_350.reduce_slot_time_to_350ms = 0UL;
  FD_TEST( !fd_slot_params_any_reduction_effective( &f_350, &es, 100UL, genesis_300.ns_per_slot ) );
  FD_TEST(  fd_slot_params_any_reduction_effective( &f_350, &es, 100UL, HIST_400MS.ns_per_slot  ) );

  fd_features_t f_200 = no_features();
  f_200.reduce_slot_time_to_200ms = 0UL;
  FD_TEST( !fd_slot_params_any_reduction_effective( &f_200, &es, 31UL, genesis_300.ns_per_slot ) );
  FD_TEST(  fd_slot_params_any_reduction_effective( &f_200, &es, 32UL, genesis_300.ns_per_slot ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_default_only();
  test_in_order_activation();
  test_range_integration();
  test_out_of_order_normalization();
  test_out_of_order_range();
  test_out_of_order_all_gates();
  test_genesis_and_reduction_check();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
