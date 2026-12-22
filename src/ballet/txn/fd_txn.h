#ifndef HEADER_fd_src_ballet_txn_fd_txn_h
#define HEADER_fd_src_ballet_txn_fd_txn_h

/* The main structure this header defines is fd_txn_t, which represents a
   Solana transaction.  A transaction, like a SQL database transaction, is the
   unit of execution atomicity in Solana, i.e. intermediate state is never
   visible to other transactions, and a failure at any point in the transaction
   causes the entire transaction to be rolled back (other than charging the
   transaction fee).

   A transaction primarily consists of a list of instructions to execute in
   sequence.  The struct fd_txn_instr_t describes one instruction.  An instruction
   specifies the invocation of a smart contract with some specified data and
   accounts.  The name 'instruction' was a poor choice, (since on-chain code is
   composed of eBPF instructions and using the same word to refer to very
   different concepts is confusing) but it's too late to change.  Thinking of a
   transaction-level instruction as a 'command' might be more useful.

   The other major component of a transaction is a list of account addresses.
   The address of any account that is referenced by any instruction in the
   transaction must appear in the list.  The address of any signer (including
   the fee payer) must appear in the list.  An account address is sometimes
   called a pubkey since it has the same format as one, though it is not always
   a public key strictly speaking (i.e. a corresponding private key may not
   exist).  Each account address in the list has associated permissions flags:
   signer/not signer and writable/readonly.  All 4 combinations are possible.
   These flags declare the transaction's intention in accessing the account,
   similar to the `mode` field of fopen( ). */

#include "../fd_ballet_base.h"

#include "../ed25519/fd_ed25519.h"
#include "../mldsa44/fd_mldsa44.h"

/* FD_TXN_VLEGACY: the initial, pre-V0 transaction format. */
#define FD_TXN_VLEGACY ((uchar)0xFF)
/* FD_TXN_V0: The second transaction format.  Includes a version number and
   potentially some address lookup tables */
#define FD_TXN_V0      ((uchar)0x00)
/* FD_TXN_V1: The third transaction format ("Transaction V1").
   See https://github.com/solana-foundation/solana-improvement-documents/pull/385

   This format removes support for address lookup tables and is the
   only transaction format that supports an MTU greater than 1232
   bytes. */
#define FD_TXN_V1      ((uchar)0x01)
/* FD_TXN_V2: The fourth transaction format ("Transaction V2").
   See https://github.com/solana-foundation/solana-improvement-documents/pull/759

   This format is identical to V1 except that the signatures are
   replaced by typed signatures, see fd_txn_sig_t. */
#define FD_TXN_V2      ((uchar)0x02)

/* FD_TXN_SIG_SCHEME_*: The signature schemes of a V2 typed signature. */
#define FD_TXN_SIG_SCHEME_ED25519 ((uchar)0x00)
#define FD_TXN_SIG_SCHEME_MLDSA44 ((uchar)0x01)

/* FD_TXN_TYPED_SIG_SZ_*: The size (in bytes) of a serialized V2 typed
   signature of each scheme: scheme || bump || public key || signature.
   Ed25519 typed signatures have no bump or public key. */
#define FD_TXN_TYPED_SIG_SZ_ED25519 (1UL+FD_ED25519_SIG_SZ)
#define FD_TXN_TYPED_SIG_SZ_MLDSA44 (1UL+1UL+FD_MLDSA44_PUBKEY_SZ+FD_MLDSA44_SIG_SZ)

/* FD_TXN_SIGNATURE_SZ: The size (in bytes) of an Ed25519 signature. */
#define FD_TXN_SIGNATURE_SZ (64UL)
/* FD_TXN_PUBKEY_SZ: The size (in bytes) of an Ed25519 public key. */
#define FD_TXN_PUBKEY_SZ    (32UL)
/* FD_TXN_ACCT_ADDR_SZ: The size (in bytes) of a Solana account address.
   Account addresses are sometimes Ed25519 public keys, but they can also be
   the output of a SHA256 hash (program derived addresses and seeded accounts),
   or just hardcoded values (sysvars accounts).  It's important that all types
   of account addresses have this same size. */
#define FD_TXN_ACCT_ADDR_SZ (32UL)
/* FD_TXN_BLOCKHASH_SZ: The size (in bytes) of a blockhash.  A blockhash is a
   SHA256 hash, giving a size of 256 bits = 32 bytes. */
#define FD_TXN_BLOCKHASH_SZ (32UL)


/* FD_TXN_SIG_MAX: The (inclusive) maximum number of signatures a transaction
   can have.

   For V0 transactions, which have an MTU of 1232 B, the maximum signatures
   that can fit in the MTU is 12.

   For V1 transactions, the spec explicitly limits the maximum number of
   signatures to 12. */
#define FD_TXN_SIG_MAX (12UL)

/* FD_TXN_ACCT_ADDR_MAX: The (inclusive) maximum number of account
   addresses that a transaction can have, across all versions.

   FD_TXN_ACCT_ADDR_MAX_V0: The (inclusive) maximum number of account
   addresses that a legacy or V0 transaction can have, including the
   addresses loaded from address lookup tables.  Before
   increase_tx_v1_account_lock_limit_96 is activated V1 transaction are
   also limited to this. */
#define FD_TXN_ACCT_ADDR_MAX    (128UL)
#define FD_TXN_ACCT_ADDR_MAX_V0 (64UL)

/* FD_TXN_ALT_ADDR_MAX: The (inclusive) maximum number of account
   addresses a transaction can load from address lookup tables.

   Because only v0 transactions have ALTs and the fee payer is always
   a static address, and the parser enforces that
   acct_addr_cnt+addr_table_adtl_cnt <= FD_TXN_ACCT_ADDR_MAX_V0, this
   is one less than FD_TXN_ACCT_ADDR_MAX_V0.

   We have this distinct bound so that we can more tightly size
   buffers that only hold addresses loaded from ALTs. */
#define FD_TXN_ALT_ADDR_MAX (FD_TXN_ACCT_ADDR_MAX_V0-1UL)

/* FD_TXN_ADDR_TABLE_LOOKUP_MAX: The (inclusive) maximum number of address
   tables that this transaction references.  This is a conservative bound:
   the 1232-byte V0 MTU and the requirement that each lookup reference at
   least one account restrict the parser to at most 31 lookups. */
#define FD_TXN_ADDR_TABLE_LOOKUP_MAX (127UL)

/* FD_TXN_INSTR_MAX: The (inclusive) maximum number of instructions a transaction
   can have. */
#define FD_TXN_INSTR_MAX             (64UL)

/* FD_TXN_INSTR_ACCT_MAX: The (inclusive) maximum number of accounts a
   single instruction can reference.
   https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/lib.rs#L17 */
#define FD_TXN_INSTR_ACCT_MAX        (255UL)


/* FD_TXN_MAX_SZ: The maximum amount of memory (in bytes) that a fd_txn can
   take up, including the instruction array and any address tables.  The
   worst-case transaction is a V0 transaction with only two account
   addresses (a program and a fee payer), and tons of empty instructions (no
   accounts, no data) and as many address table lookups loading a single
   account as possible.

   Worst-case V0 transaction: only 2 accounts, 64 empty instructions
   (no accounts, no data), 24 address lookup table lookups loading
   a single account:
     sizeof(fd_txn_t)                    =  22
     64 × sizeof(fd_txn_instr_t)         = 640 +
     24 × sizeof(fd_txn_acct_addr_lut_t) = 192 +
                                         = 854

   Worst-case V1 transaction: 64 empty instructions, no ALTs as
   ALTs are not allowed in V1 transactions:
     sizeof(fd_txn_t)                    =  22
     64 × sizeof(fd_txn_instr_t)         = 640 +
                                         = 662

   So the worst-case parsed transaction size is the V0 transaction
   case. */
#define FD_TXN_MAX_SZ                (854UL)


/* FD_TXN_MTU: The maximum size (in bytes, inclusive) of a serialized
   transaction, across all transaction version formats. */
#define FD_TXN_MTU                  (8192UL)

/* FD_TXN_MTU_V1_4K: The maximum size (in bytes, inclusive) of a
   serialized V1 transaction before tx_v1_8k_size_limit_enabled is
   activated. */
#define FD_TXN_MTU_V1_4K            (4096UL)

/* FD_TXN_MTU_V0: The maximum size (in bytes, inclusive) of a serialized
   legacy or V0 transaction.

   Any transaction that has an MTU larger than this is required to
   use the transaction V1 format. */
#define FD_TXN_MTU_V0               (1232UL)

/* FD_TXN_MIN_SERIALIZED_SZ: The minimum size (in bytes) of a serialized
   transaction, using fd_txn_parse() verification rules.

   Minimum legacy transaction size: 134
   Minimum v0 transaction size:     136
   Minimum v1 transaction size:     138
   Minimum v2 transaction size:     139 */
#define FD_TXN_MIN_SERIALIZED_SZ     (134UL)

/* BEGIN Agave limits */

/* Maximum number of accounts that a transaction may lock. */
#define MAX_TX_ACCOUNT_LOCKS         (128UL)
/* Maximum number of accounts that a v1 transaction may lock after
   increase_tx_v1_account_lock_limit_96 is activated and before
   increase_tx_v1_account_lock_limit_128 is activated. */
#define MAX_TX_ACCOUNT_LOCKS_V1_96   (96UL)
/* Maximum number of accounts that a v0 or legacy transaction may
   lock. */
#define MAX_TX_ACCOUNT_LOCKS_V0      (64UL)

/* In the FD runtime, we've sized things assuming up to
   MAX_TX_ACCOUNT_LOCKS accounts per transaction. We rely on the txn
   parser to enforce this limit, up till the point of
   validate_account_locks(). If the txn parser bumps the account limit,
   then we might overflow in the runtime. */
FD_STATIC_ASSERT( MAX_TX_ACCOUNT_LOCKS==FD_TXN_ACCT_ADDR_MAX, num_accounts_per_txn );
FD_STATIC_ASSERT( MAX_TX_ACCOUNT_LOCKS_V0==FD_TXN_ACCT_ADDR_MAX_V0, num_accounts_per_v0_txn );

/* END Agave limits */


/* A Solana transaction instruction, i.e. one command or step to execute in a
   transaction.

   An instruction tells the runtime to execute one on-chain program (smart
   contract) with some arguments (think argc, argv).  The arguments come in the
   form of binary data and/or accounts, each of which is variable-sized and
   optional.

   Note that instructions specify accounts by giving an index into the
   transaction-level list of account addresses.  This means there are
   essentially two layers of indirection: a 1 B index to a 32 B address which
   specifies an account. */
struct fd_txn_instr {
  /* program_id: The on-chain program that this instruction invokes,
     represented as the index of the program's account address in the
     containing transaction's list of account addresses. */
  uchar   program_id;
  uchar   _padding_reserved_1; /* explicitly declare what the compiler would
                                  insert anyways */

  /* acct_cnt: The number of accounts this instruction references.
     N.B. The parser accepts at most 255 account indices per instruction;
     indices may repeat. */
  ushort  acct_cnt;

  /* data_sz: The size (in bytes) of the data passed to this instruction. The
     data itself is included in the transaction, so is limited to the overall
     transaction size. */
  ushort  data_sz;

  /* acct_off: The offset (relative to the start of the transaction) in bytes
     where the account address index array starts.  This array has size
     acct_cnt.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then the array (payload+acct_off)[i]
     for i in [0, acct_cnt) gives all of the accounts passed to this
     instruction.  As with the program_id, these accounts are represented as
     indices into the transaction's list of account addresses.
     */
  ushort  acct_off;

  /* data_off: The offset (relative to the start of the transaction) in bytes
     where the instruction data array starts.  This array has size data_sz.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then the array (payload+data_off)[i]
     for i in [0, data_sz) gives the binary data passed to this instruction. */
  ushort  data_off;
};

typedef struct fd_txn_instr fd_txn_instr_t;


/* fd_txn_t: A Solana transaction. As explained above, a transaction is mostly
   a list of instructions, but there are a few other major components:
   - a list of account addresses,
   - the hash of a recent block (used as a nonce and TTL), and
   - potentially (if it's a V0 transaction) some address lookup tables. */
struct fd_txn {
  /* transaction_version: The version number of this transaction. Currently
     must be one of { FD_TXN_VLEGACY, FD_TXN_V0, FD_TXN_V1, FD_TXN_V2 }. */
  uchar       transaction_version;

  /* signature_cnt: The number of signatures in this transaction. signature_cnt
     in [1, FD_TXN_SIG_MAX]. */
  uchar       signature_cnt;

  /* signature_off: The offset (relative to the start of the transaction) in
     bytes where the signatures start.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then signature i starts at
     (payload+signature_off)[ FD_TXN_SIGNATURE_SZ*i ] for i in
     [0, signature_cnt).

     For V2 transactions the typed signatures start at this offset and
     are not fixed size.  Use fd_txn_sig_next to walk them. */

  ushort      signature_off;

  /* message_off: The offset (relative to the start of the transaction)
     in bytes where the 'message' starts.

     The message is the part of the transaction covered by the
     signatures.

     For legacy/V0 transactions, the signatures are at the front of the
     packet and the message is at the end, so the message spans from
     message_off to the end of the packet.

     For V1/V2 transactions, the message is at the front of the packet
     and the signatures are at the end, so the message spans from
     message_off to signature_off.

     Use fd_txn_msg_sz( txn, payload_sz ) to determine the length of
     the message. */
  ushort      message_off;

  /* readonly_signed_cnt: Of the signature_cnt signatures, readonly_signed_cnt
     of them are read only. Since there must be a fee payer,
     readonly_signed_cnt in [0, signature_cnt) */
  uchar       readonly_signed_cnt;

  /* readonly_unsigned_cnt: Of the account addresses that don't have an
     accompanying signature, readonly_unsigned_cnt of them are read only.
     readonly_unsigned_cnt in [0, acct_addr_cnt-signature_cnt].  Excludes any
     accounts from address table lookups. */
  uchar       readonly_unsigned_cnt;

  /* acct_addr_cnt: The number of account addresses in this transaction.
     acct_addr_cnt in [1, FD_TXN_ACCT_ADDR_MAX].  Excludes any accounts from
     address table lookups. */
  ushort      acct_addr_cnt;

  /* acct_addr_off: The offset (relative to the start of the transaction) in
     bytes where the account addresses start.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then the array
     (payload+acct_addr_off)[ FD_TXN_ACCT_ADDR_SZ*i ] for i in [0, account_cnt)
     gives all of the account addresses in this transaction.  Since
     (payload+acct_addr_off) points inside the packet, it should be treated as
     pointing to unaligned data.

     The order of these addresses is important, because it determines the
     "permission flags" for the account in this transaction.
     Accounts ordered:
                                          Index Range                                 |   Signer?    |  Writeable?
     ---------------------------------------------------------------------------------|--------------|-------------
      [0,                                     signature_cnt - readonly_signed_cnt)    |  signer      |   writable
      [signature_cnt - readonly_signed_cnt,   signature_cnt)                          |  signer      |   readonly
      [signature_cnt,                         acct_addr_cnt - readonly_unsigned_cnt)  |  not signer  |   writable
      [acct_addr_cnt - readonly_unsigned_cnt, acct_addr_cnt)                          |  not signer  |   readonly
     */
  ushort      acct_addr_off;

  /* recent_blockhash_off: The offset (relative to the start of the
     transaction) in bytes where the recent blockhash starts.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then (payload+recent_blockhash_off) is
     a pointer to the blockhash. Since the resulting pointer points inside the
     packet, it should be treated as pointing to unaligned data. For legacy
     and V0 transactions, recent_blockhash_off is 5 or 6 (mod 32); for V1,
     it is 8. */
  ushort      recent_blockhash_off;

  /* addr_table_lookup_cnt: The number of address lookup tables this
     transaction contains.  Must be 0 if transaction_version==FD_TXN_VLEGACY.
     addr_table_lookup_cnt in [0, FD_TXN_ADDR_TABLE_LOOKUP_MAX]. */
  uchar       addr_table_lookup_cnt;

  /* addr_table_adtl_writable_cnt: The total number of writable account
     addresses across all of the address table lookups.
     addr_table_adtl_writable_cnt in [0, addr_table_adtl_cnt]. */
  uchar       addr_table_adtl_writable_cnt;

  /* addr_table_adtl_cnt: The total number of account addresses summed across
     all the address lookup tables. addr_table_adtl_cnt in
     [0, FD_TXN_ACCT_ADDR_MAX_V0 - acct_addr_cnt]. Since acct_addr_cnt > 0,
     addr_table_adtl_cnt <= FD_TXN_ALT_ADDR_MAX. */
  uchar      addr_table_adtl_cnt;

  uchar      _padding_reserved_1; /* explicit padding the compiler would have
                                     inserted anyways */

  /* v1_txn_config_values_off: The offset relative to the start of the
     transaction of the config values region.  The config values region
     contains the fields which the V1 config mask indicates are
     present, packed together.  Fields which are not present are not
     included, not set to zero.

     Legacy/V0 transactions have no config mask, so this field is 0
     for legacy/v0 transactions. */
  ushort     v1_txn_config_values_off;

  /* From the address table lookups, we can add the following to the above table
                                                Index Range                                         |   Signer?    |  Writeable?
     -----------------------------------------------------------------------------------------------|--------------|-------------
     ...
      [acct_addr_cnt,                                acct_addr_cnt + addr_table_adtl_writable_cnt)  |  not signer  |   writable
      [acct_addr_cnt + addr_table_adtl_writable_cnt, acct_addr_cnt + addr_table_adtl_cnt)           |  not signer  |   readonly
      */

  /* instr_cnt: The number of instructions in this transaction.
     instr_cnt in [0, FD_TXN_INSTR_MAX]. */
  ushort      instr_cnt;

  /* instr: The array of instructions in this transaction. It's a "flexible array
     member" since C does not allow the pretty typical 0-len array at the end
     of the struct trick.
     Indexed [0, instr_cnt). */
  fd_txn_instr_t instr[ ];

  /* Logically, there's another field here:
     address_tables: The address tables this transaction imports and which
     accounts from them are selected for inclusion in this transaction's
     overall list of accounts. Indexed [0, addr_table_lookup_cnt).
  fd_txn_acct_addr_lut_t address_tables[ ];
     To access it, call fd_txn_get_address_tables( ). */

};

typedef struct fd_txn fd_txn_t;

/* fd_txn_acct_addr_lut: An on-chain address lookup table. Solana added this to
   the Transaction v2 spec in order to allow a transaction to reference more
   accounts. This struct specifies which account addresses from an on-chain
   list should be selected to include in the list of account addresses
   available to instructions in this transaction */
struct fd_txn_acct_addr_lut {
  /* addr_off: The offset (relative to the start of the transaction) in bytes
     where the address of the account containing the list of to load is stored.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then
     (fd_txn_acct_addr_t*)(payload+addr_off) is a pointer to the account
     address.  Since (payload+acct_addr_off) points inside the packet, it
     should be treated as pointing to unaligned data. */
  ushort addr_off;

  /* writable_cnt: The number of account addresses this LUT selects as writable
     from the on-chain list. */
  uchar  writable_cnt;
  /* readonly_cnt: The number of account addresses this LUT selects as read
     only from the on-chain list. */
  uchar  readonly_cnt;

  /* writable_off: The offset (relative to the start of the transaction) in
     bytes where the writable account indices begins.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then (payload+writable_off)[i] for i
     in [0, writable_cnt) gives the indices into the on-chain list that are
     selected for inclusion in this transaction's list of account addresses as
     writable accounts. */
  ushort writable_off;

  /* readonly_off: The offset (relative to the start of the transaction) in
     bytes where the read only account indices begins.

     Specifically, if uchar const * payload is a pointer to the first byte of
     the transaction data in the packet, then (payload+readonly_off)[i] for i
     in [0, readonly_cnt) gives the indices into the on-chain list that are
     selected for inclusion in this transaction's list of account addresses as
     read only accounts. */
  ushort readonly_off;
};

typedef struct fd_txn_acct_addr_lut fd_txn_acct_addr_lut_t;

#define FD_TXN_PARSE_COUNTERS_RING_SZ (32UL)

/* Counters for collecting some metrics about the outcome of parsing
   transactions */
struct fd_txn_parse_counters {
  /* success_cnt: the number of times a transaction parsed successfully */
  ulong success_cnt;
  /* failure_cnt: the number of times a transaction was ill-formed and failed
     to parse for any reason */
  ulong failure_cnt;
  /* failure_ring: some information about the causes of recent transaction
     parsing failures.  Specifically, the line of code which detected that the
     ith malformed transaction was malformed maps to
     failure_ring[ i%FD_TXN_PARSE_COUNTERS_RING_SZ ] (where i starts at 0), and the
     last instance mapping to each element of the array is the one that is
     actually present.  If fewer than FD_TXN_PARSE_COUNTERS_RING_SZ failures have
     occurred, the contents of some entries in this array are undefined. */
  ulong failure_ring[ FD_TXN_PARSE_COUNTERS_RING_SZ ];
};
typedef struct fd_txn_parse_counters fd_txn_parse_counters_t;

FD_PROTOTYPES_BEGIN
/* fd_txn_get_address_tables: Returns the array of address tables in this
   transaction.  This depends on the value of txn->instr_cnt being correct.  The
   lifetime of the returned pointer is the same as the fd_txn_t pointer passed
   as an argument, so it's not necessary to free the returned pointer
   separately.  Treat it as if this function returned a pointer to a member of
   the struct.  Suppose x=fd_txn_get_address_tables( txn ), then x[ i ] is valid
   for i in [0, txn->addr_table_lookup_cnt ). */
static inline fd_txn_acct_addr_lut_t *
fd_txn_get_address_tables( fd_txn_t * txn ) {
  return (fd_txn_acct_addr_lut_t *)(txn->instr + txn->instr_cnt);
}

static inline fd_txn_acct_addr_lut_t const *
fd_txn_get_address_tables_const( fd_txn_t const * txn ) {
  return (fd_txn_acct_addr_lut_t const *)(txn->instr + txn->instr_cnt);
}

/* fd_acct_addr_t: An Solana account address, which may be an Ed25519
   public key, a SHA256 hash from a program derived address, a hardcoded
   sysvar, etc.  This type does not imply any alignment. */
union fd_acct_addr {
  uchar b[FD_TXN_ACCT_ADDR_SZ];
};
typedef union fd_acct_addr fd_acct_addr_t;

/* fd_txn_get_{signatures, acct_addrs}: Returns the array of Ed25519
   signatures or account addresses (commonly, yet imprecisely called
   pubkeys), respectively, in `payload`, the serialization of the
   transaction described by `txn`.  The number of signatures is seen in
   `txn->signature_cnt` and the number of account addresses is in
   `txn->acct_addr_cnt`.

   The lifetime of the returned signature is the lifetime of `payload`.
   Expect the returned pointer to point to memory with no particular
   alignment.  U.B. If `payload` and `txn` were not arguments to a valid
   `fd_txn_parse` call or if either was modified after the parse call.

   Not valid for V2 transactions, use fd_txn_sig_next instead.
   */
FD_FN_PURE static inline fd_ed25519_sig_t const *
fd_txn_get_signatures( fd_txn_t const * txn,
                       void     const * payload ) {
   return (fd_ed25519_sig_t const *)((ulong)payload + (ulong)txn->signature_off);
}

/* fd_txn_is_v1_layout returns 1 if the transaction uses the V1 wire
   layout (V1 or V2) and 0 otherwise. */
FD_FN_PURE static inline int
fd_txn_is_v1_layout( fd_txn_t const * txn ) {
  return (txn->transaction_version==FD_TXN_V1) | (txn->transaction_version==FD_TXN_V2);
}

/* fd_txn_sig_t describes one signature of a transaction.  For
   legacy/V0/V1 transactions and Ed25519 typed signatures the signer's
   public key is its account address, so public_key is NULL and bump is
   0. */
struct fd_txn_sig {
  uchar         scheme;     /* FD_TXN_SIG_SCHEME_* */
  uchar         bump;
  uchar const * public_key; /* FD_MLDSA44_PUBKEY_SZ bytes or NULL */
  uchar const * sig;        /* sig_sz bytes */
  ulong         sig_sz;     /* FD_ED25519_SIG_SZ or FD_MLDSA44_SIG_SZ */
};
typedef struct fd_txn_sig fd_txn_sig_t;

/* fd_txn_sig_next decodes the signature that starts at cur into out
   and returns a pointer to the start of the next signature.  The
   first signature starts at payload+txn->signature_off and there are
   txn->signature_cnt of them.  The i-th signature is that of the
   account address at index i.  Same lifetime and U.B. rules as
   fd_txn_get_signatures. */
static inline uchar const *
fd_txn_sig_next( fd_txn_t const * txn,
                 uchar const *    cur,
                 fd_txn_sig_t *   out ) {
  if( FD_LIKELY( txn->transaction_version!=FD_TXN_V2 ) ) {
    *out = (fd_txn_sig_t){ .scheme = FD_TXN_SIG_SCHEME_ED25519, .sig = cur, .sig_sz = FD_ED25519_SIG_SZ };
    return cur+FD_TXN_SIGNATURE_SZ;
  }
  if( FD_LIKELY( cur[ 0 ]==FD_TXN_SIG_SCHEME_ED25519 ) ) {
    *out = (fd_txn_sig_t){ .scheme = FD_TXN_SIG_SCHEME_ED25519, .sig = cur+1UL, .sig_sz = FD_ED25519_SIG_SZ };
    return cur+FD_TXN_TYPED_SIG_SZ_ED25519;
  }
  *out = (fd_txn_sig_t){ .scheme     = FD_TXN_SIG_SCHEME_MLDSA44,
                         .bump       = cur[ 1 ],
                         .public_key = cur+2UL,
                         .sig        = cur+2UL+FD_MLDSA44_PUBKEY_SZ,
                         .sig_sz     = FD_MLDSA44_SIG_SZ };
  return cur+FD_TXN_TYPED_SIG_SZ_MLDSA44;
}

/* fd_txn_sig0 returns a pointer to the first FD_TXN_SIGNATURE_SZ bytes
   of the fee payer's signature, which identify the transaction. */
static inline uchar const *
fd_txn_sig0( fd_txn_t const * txn,
             uchar const *    payload ) {
  fd_txn_sig_t sig[1];
  fd_txn_sig_next( txn, payload+txn->signature_off, sig );
  return sig->sig;
}

FD_FN_PURE static inline fd_acct_addr_t const *
fd_txn_get_acct_addrs( fd_txn_t const * txn,
                       void     const * payload ) {
  return (fd_acct_addr_t const *)((ulong)payload + (ulong)txn->acct_addr_off);
}

FD_FN_PURE static inline uchar const *
fd_txn_get_recent_blockhash( fd_txn_t const * txn,
                             void     const * payload ) {
  return (uchar const *)((ulong)payload + (ulong)txn->recent_blockhash_off);
}

FD_FN_PURE static inline uchar const *
fd_txn_get_instr_accts( fd_txn_instr_t const * instr,
                        void           const * payload ) {
  return (uchar const *)((ulong)payload + (ulong)instr->acct_off);
}

FD_FN_PURE static inline uchar const *
fd_txn_get_instr_data( fd_txn_instr_t const * instr,
                       void           const * payload ) {
  return (uchar const *)((ulong)payload + (ulong)instr->data_off);
}

/* fd_txn_align returns the alignment in bytes required of a region of
   memory to be used as a fd_txn_t.  It is the same as
   alignof(fd_txn_t). */
static inline ulong
fd_txn_align( void ) {
  return alignof(fd_txn_t);
}

/* fd_txn_footprint: Returns the total size of txn, including the
   instructions and the address tables (if any). */
static inline ulong
fd_txn_footprint( ulong instr_cnt,
                  ulong addr_table_lookup_cnt ) {
  return sizeof(fd_txn_t) + instr_cnt*sizeof(fd_txn_instr_t) + addr_table_lookup_cnt*sizeof(fd_txn_acct_addr_lut_t);
}


/* Each account address in a transaction has 3 independent binary
   properties:
   -  readonly/writable: this is enforced in the runtime, but a
       transaction fails if it tries to modify the contents of an
       account it marks as readonly
   -  signer/nonsigner: the sigverify tile ensures that the transaction
       has been validly signed by the key associated to each account
       address marked as a signer
   -  immediate/address lookup table: account addresses can come from
       the transaction itself ("immediate"), which is the only option
       for legacy transactions, or from an address lookup table

   For example, the fee payer must be writable, a signer, and immediate.

   From these properties, we can make categories of account addresses
   for counting and iterating over account addresses.  Since these
   properties can be set independently, it would seem to give us 2*2*2=8
   categories of accounts based on the properties, but account addresses
   that come from an address lookup table cannot be signers, giving 6
   raw categories instead of 8.

   The individual types of accounts are defined as bitflags so that
   combination categories can be created easily, e.g. all readonly
   accounts or all signers. */

/*                                                        Signer?   Writable?   Source? */
#define FD_TXN_ACCT_CAT_WRITABLE_SIGNER         0x01  /*    Yes        Yes        imm   */
#define FD_TXN_ACCT_CAT_READONLY_SIGNER         0x02  /*    Yes        No         imm   */
#define FD_TXN_ACCT_CAT_WRITABLE_NONSIGNER_IMM  0x04  /*    No         Yes        imm   */
#define FD_TXN_ACCT_CAT_READONLY_NONSIGNER_IMM  0x08  /*    No         No         imm   */
#define FD_TXN_ACCT_CAT_WRITABLE_ALT            0x10  /*    No         Yes       lookup */
#define FD_TXN_ACCT_CAT_READONLY_ALT            0x20  /*    No         No        lookup */

/* Define some groupings for convenience.  In the
   table below, "Any" means "don't care" */
#define FD_TXN_ACCT_CAT_WRITABLE                0x15  /*   Any         Yes        Any   */
#define FD_TXN_ACCT_CAT_READONLY                0x2A  /*   Any         No         Any   */
#define FD_TXN_ACCT_CAT_SIGNER                  0x03  /*   Yes         Any       Any/imm*/
#define FD_TXN_ACCT_CAT_NONSIGNER               0x3C  /*   No          Any        Any   */
#define FD_TXN_ACCT_CAT_IMM                     0x0F  /*   Any         Any        imm   */
#define FD_TXN_ACCT_CAT_ALT                     0x30  /*   No          Any       lookup */
#define FD_TXN_ACCT_CAT_NONE                    0x00  /*      --- Empty set ---         */
#define FD_TXN_ACCT_CAT_ALL                     0x3F  /*   Any         Any        Any   */

/* fd_txn_account_cnt: Returns the number of accounts referenced by this
   transaction that have the property specified by include_category.
   txn must be a pointer to a valid transaction.  include_cat must be
   one of the previously defined FD_TXN_ACCT_CAT_* values.  Ideally,
   include_cat should be a compile-time constant, in which case this
   function typically compiles to about 3 instructions. */
static inline ulong
fd_txn_account_cnt( fd_txn_t const * txn,
                    int              include_cat ) {
  ulong cnt = 0UL;
  if( include_cat & FD_TXN_ACCT_CAT_WRITABLE_SIGNER        ) cnt += (ulong)txn->signature_cnt - (ulong)txn->readonly_signed_cnt;
  if( include_cat & FD_TXN_ACCT_CAT_READONLY_SIGNER        ) cnt += (ulong)txn->readonly_signed_cnt;
  if( include_cat & FD_TXN_ACCT_CAT_READONLY_NONSIGNER_IMM ) cnt += (ulong)txn->readonly_unsigned_cnt;
  if( include_cat & FD_TXN_ACCT_CAT_WRITABLE_ALT           ) cnt += (ulong)txn->addr_table_adtl_writable_cnt;
  if( include_cat & FD_TXN_ACCT_CAT_WRITABLE_NONSIGNER_IMM )
    cnt += (ulong)txn->acct_addr_cnt - (ulong)txn->signature_cnt - (ulong)txn->readonly_unsigned_cnt;
  if( include_cat & FD_TXN_ACCT_CAT_READONLY_ALT           )
    cnt += (ulong)txn->addr_table_adtl_cnt - (ulong)txn->addr_table_adtl_writable_cnt;

  return cnt;
}

/* fd_txn_acct_iter_{init, next, end, idx}: These functions are used for
   iterating over the accounts in a transaction that have the property
   specified by include_cat.

   Example usage:

   fd_txn_acct_addr_t const * acct = fd_txn_get_acct_addrs( txn, payload );
   for( fd_txn_acct_iter_t i=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE );
         i!=fd_txn_acct_iter_end(); i=fd_txn_acct_iter_next( i ) ) {
     // Do something with acct[ fd_txn_acct_iter_idx( i ) ]
   }

   For fd_txn_acct_iter_init, txn must be a pointer to a valid
   transaction and include_cat must be one of the FD_TXN_ACCT_CAT_*
   values defined above (or a bitwise combination of them).  On
   completion, returns a value i such that fd_txn_acct_iter_idx( i ) is
   the index of the first account address meeting the specified
   criteria, or i==fd_txn_acct_iter_end() if there aren't any account
   addresses that meet the criteria.

   For fd_acct_iter_next, cur should be the current value of the
   iteration variable.  Advances the iteration variable such that
   fd_txn_acct_iter_idx( i ) is the index of the next account meeting
   the initially specified criteria, or i==fd_txn_acct_iter_end() if
   there aren't any more account addresses meeting the criteria.  It is
   undefined behavior to call fd_acct_iter_next with a value of cur not
   returned by a call to either fd_acct_iter_init or fd_acct_iter_next.
   It's also U.B. to call fd_acct_iter_next after fd_acct_iter_end has
   been returned.

   fd_txn_acct_iter_t should be treated as an opaque handle and not
   modified other than by using fd_txn_acc_iter_next.  You can peek and
   see that it's a ulong, so it fits in a register and doesn't need to
   be destroyed or cleaned up.  It's safe to save a fd_txn_acct_iter_t
   value to resume iteration later with the same transaction. */

typedef ulong fd_txn_acct_iter_t;

/* Account addresses are categorized into 6 categories, and all the
   account addresses for each category are stored contiguously.  This
   means that for any subset of the 6 categories that the user wants to
   iterate over, there are at most 3 disjoint ranges.

   For any iteration space I, we can choose 6 integers
   {start,count}_{0,1,2} so that
    I = [start0, start0+count0) U [start1, start1+count1)
                                U [start2, start2+count2)
   Any empty intervals are represented as [0, 0).
   We store the control word as a single ulong with start0 in the low
   order bits.  Then the current account index can be retrieved by
   taking the low order byte, and the count remaining in the current
   interval is the second lowest byte.  We can update both in one
   instruction by subtracting 255. */

static inline fd_txn_acct_iter_t FD_FN_PURE
fd_txn_acct_iter_init( fd_txn_t const * txn,
                       int              include_cat ) {
  /* Our goal is to output something that looks like [start0, count0,
     start1, count1, start2, count2, 0, 0] from lowest order to highest.
     We construct the potentially 3 (start, count) pairs and then
     branchlessly get rid of any empty ones. */
  ulong control[3] = { 0 }; /* High 6 bytes of each stay element not touched */
  ulong i = (ulong)(-1L);   /* So that it is 0 post increment */

  /* Make references more convenient.  Dead code elimination seems to
     take care of the unneeded ones. */
  ulong s = txn->signature_cnt;
  ulong q = txn->readonly_signed_cnt;
  ulong r = txn->readonly_unsigned_cnt;
  ulong a = txn->acct_addr_cnt;
  ulong t = txn->addr_table_adtl_cnt;
  ulong u = txn->addr_table_adtl_writable_cnt;

  /* All the branches here should be known at compile time. */
  /* If WRITABLE_SIGNER is included, then f>>1 is 0, so the second
     branch will always be true, setting control[0]=0. */
# define INCLUDE_RANGE(f, start, cnt)                        \
  if( include_cat & (f) ) {                                  \
    if( !(include_cat & ((f)>>1) ) ) control[ ++i ]=(start); \
    control[ i ] += (cnt)<<8;                                \
  }

  INCLUDE_RANGE( FD_TXN_ACCT_CAT_WRITABLE_SIGNER,          0, s-q   );
  INCLUDE_RANGE( FD_TXN_ACCT_CAT_READONLY_SIGNER,        s-q, q     );
  INCLUDE_RANGE( FD_TXN_ACCT_CAT_WRITABLE_NONSIGNER_IMM,   s, a-r-s );
  INCLUDE_RANGE( FD_TXN_ACCT_CAT_READONLY_NONSIGNER_IMM, a-r, r     );
  INCLUDE_RANGE( FD_TXN_ACCT_CAT_WRITABLE_ALT,             a, u     );
  INCLUDE_RANGE( FD_TXN_ACCT_CAT_READONLY_ALT,           a+u, t-u   );
# undef INCLUDE_RANGE

  /* We now need to delete the empty intervals (if any). */
  ulong control0 = control[0];
  ulong control1 = control[1];
  ulong control2 = control[2];

  int control2_empty = !(control2&0xFF00UL);
  control2 = fd_ulong_if( control2_empty, 0UL,      control2 );

  int control1_empty = !(control1&0xFF00UL);
  control1 = fd_ulong_if( control1_empty, control2, control1 );
  control2 = fd_ulong_if( control1_empty, 0UL,      control2 );

  int control0_empty = !(control0&0xFF00UL);
  control0 = fd_ulong_if( control0_empty, control1, control0 );
  control1 = fd_ulong_if( control0_empty, control2, control1 );
  control2 = fd_ulong_if( control0_empty, 0UL,      control2 );

  return control0 | (control1<<16) | (control2<<32);
}

static inline fd_txn_acct_iter_t FD_FN_CONST
fd_txn_acct_iter_next( fd_txn_acct_iter_t cur ) {
  cur = cur + 0x0001UL - 0x0100UL; /* Increment low byte, decrement count */
  /* Move to the next interval if we're done with this one. */
  return fd_ulong_if( cur&0xFF00UL, cur, cur>>16 );
}

static inline fd_txn_acct_iter_t FD_FN_CONST fd_txn_acct_iter_end( void                   ) { return 0UL;          }
static inline ulong              FD_FN_CONST fd_txn_acct_iter_idx( fd_txn_acct_iter_t cur ) { return cur & 0xFFUL; }

/* fd_txn_parse_core: Parses a transaction from the canonical encoding, i.e.
   the format used on the wire.

   Payload points to the first byte of encoded transaction, e.g. the
   first byte of the UDP/Quic payload if the transaction comes from the
   network.  The encoded transaction must occupy exactly [payload,
   payload+payload_sz), i.e. this method will read no more than
   payload_sz bytes from payload, but it will reject the transaction if
   it contains extra padding at the end or continues past
   payload+payload_sz.

   out_buf is the memory where the parsed transaction will be stored.
   out_buf must be non-NULL and have room for at least FD_TXN_MAX_SZ
   bytes.

   Returns the total size of the resulting fd_txn struct on success and
   0 on failure.  On failure, the contents of out_buf are undefined,
   although nothing will be written beyond FD_TXN_MAX_SZ bytes.

   If counters_opt is non-NULL, some counters about the result of the
   parsing process will be accumulated into the struct pointed to by
   counters_opt.  Note: The returned txn object is not self-contained
   since it refers to byte ranges inside the payload.

   payload_sz_opt, if supplied, gets filled with the total bytes this txn
   uses (allowing for walking of an entry/microblock). If it is not supplied, the
   parse will return an error if the payload_sz does not exactly match. */

ulong
fd_txn_parse_core( uchar const             * payload,
                   ulong                     payload_sz,
                   void                    * out_buf,
                   fd_txn_parse_counters_t * counters_opt,
                   ulong *                   payload_sz_opt );


/* fd_txn_parse: Convenient wrapper around fd_txn_parse_core that eliminates some optional arguments */
static inline ulong
fd_txn_parse( uchar const * payload, ulong payload_sz, void * out_buf, fd_txn_parse_counters_t * counters_opt ) {
  return fd_txn_parse_core( payload, payload_sz, out_buf, counters_opt, NULL );
}

/* fd_txn_msg_sz returns the size in bytes of the signed message region
   of a transaction - not including the transaction signatures.

   The message bytes begin at message_off, relative to the start of
   the payload.

   Where these bytes are located in the transaction payload is
   dependent on the transaction format: legacy/V0 transactions have
   signatures at the front and then the message, whereas V1/V2
   transactions have the message at the front and then the signatures.

   fd_txn_msg_sz and message_off should always be used together. */
FD_FN_PURE static inline ulong
fd_txn_msg_sz( fd_txn_t const * txn,
               ulong            payload_sz ) {
  ulong msg_end = fd_txn_is_v1_layout( txn ) ? (ulong)txn->signature_off : payload_sz;
  return msg_end - (ulong)txn->message_off;
}

/* fd_txn_is_writable: Is the account at the supplied index writable

     Accounts ordered:
                                          Index Range                                 |   Signer?    |  Writeable?
     ---------------------------------------------------------------------------------|--------------|-------------
      [0,                                     signature_cnt - readonly_signed_cnt)    |  signer      |   writable
      [signature_cnt,                         acct_addr_cnt - readonly_unsigned_cnt)  |  not signer  |   writable
*/

static inline int
fd_txn_is_writable( fd_txn_t const * txn, ushort idx ) {
  if (txn->transaction_version == FD_TXN_V0 && idx >= txn->acct_addr_cnt) {
    if (idx < (txn->acct_addr_cnt + txn->addr_table_adtl_writable_cnt)) {
      return 1;
    }
    return 0;
  }

  if (idx < (txn->signature_cnt - txn->readonly_signed_cnt))
    return 1;
  if ((idx >= txn->signature_cnt) & (idx < (txn->acct_addr_cnt - txn->readonly_unsigned_cnt)))
    return 1;

  return 0;
}

/* fd_txn_is_signer: Is the account at the supplied index a signer

     Accounts ordered:
                                          Index Range                                 |   Signer?    |  Writeable?
     ---------------------------------------------------------------------------------|--------------|-------------
      [0,                                     signature_cnt - readonly_signed_cnt)    |  signer      |   writable
      [signature_cnt - readonly_signed_cnt,   signature_cnt)                          |  signer      |   readonly
*/
static inline int
fd_txn_is_signer( fd_txn_t const * txn, int idx ) {
  return idx < txn->signature_cnt;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_txn_fd_txn_h */
