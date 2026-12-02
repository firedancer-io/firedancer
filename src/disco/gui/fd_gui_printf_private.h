#ifndef HEADER_fd_src_disco_gui_fd_gui_printf_private_h
#define HEADER_fd_src_disco_gui_fd_gui_printf_private_h

#include "fd_gui_printf.h"
#include "../../waltz/http/fd_http_server_private.h"
#include "../../ballet/utf8/fd_utf8.h"
#include "../../util/bits/fd_float.h"

static inline void
jsonp_strip_trailing_comma( fd_http_server_t * http ) {
  if( FD_LIKELY( !http->stage_err &&
                 http->stage_len>=1UL &&
                 http->oring[ (http->stage_off%http->oring_sz)+http->stage_len-1UL ]==(uchar)',' ) ) {
    http->stage_len--;
  }
}

static inline uchar *
jsonp_put( uchar *      q,
           char const * s,
           ulong        len ) {
  fd_memcpy( q, s, len );
  return q+len;
}

static inline uchar *
jsonp_put_key( uchar *      q,
               char const * key,
               ulong        key_len ) {
  *q++ = '"';
  q = jsonp_put( q, key, key_len );
  *q++ = '"';
  *q++ = ':';
  return q;
}

static inline uchar *
jsonp_put_ulong( uchar * q,
                 ulong   value ) {
  return (uchar *)fd_cstr_append_ulong_as_text( (char *)q, ' ', '\0', value, fd_ulong_base10_dig_cnt( value ) );
}

static inline uchar *
jsonp_put_long( uchar * q,
                long    value ) {
  ulong mag = value<0L ? (ulong)-(value+1L)+1UL : (ulong)value;
  return (uchar *)fd_cstr_append_ulong_as_text( (char *)q, ' ', value<0L ? '-' : '\0', mag, fd_ulong_base10_dig_cnt( mag )+(ulong)(value<0L) );
}

static inline uchar *
jsonp_field_start( fd_http_server_t * http,
                   char const *       key,
                   ulong              value_max ) {
  if( FD_UNLIKELY( http->stage_err ) ) return NULL; /* as printf: nothing more until unstaged */

  ulong key_len = key ? strlen( key ) : 0UL;
  ulong need    = key_len+3UL+value_max;
  ulong avail   = http->oring_sz-http->stage_len;
  ulong spec    = fd_ulong_min( fd_ulong_max( need, 1024UL ), fd_ulong_max( need, avail ) );
  uchar * p = fd_http_server_append_start( http, spec );
  if( FD_UNLIKELY( !p ) ) return NULL;
  if( FD_LIKELY( key ) ) p = jsonp_put_key( p, key, key_len );
  return p;
}

static inline void
jsonp_field_end( fd_http_server_t * http,
                 uchar const *      end ) {
  fd_http_server_append_end( http, (ulong)(end-(http->oring+(http->stage_off%http->oring_sz)+http->stage_len)) );
}

static inline void
jsonp_open_object( fd_http_server_t * http,
                   char const *       key ) {
  uchar * q = jsonp_field_start( http, key, 1UL );
  if( FD_UNLIKELY( !q ) ) return;
  *q++ = '{';
  jsonp_field_end( http, q );
}

static inline void
jsonp_close_object( fd_http_server_t * http ) {
  jsonp_strip_trailing_comma( http );
  uchar * q = jsonp_field_start( http, NULL, 2UL );
  if( FD_UNLIKELY( !q ) ) return;
  jsonp_field_end( http, jsonp_put( q, "},", 2UL ) );
}

static inline void
jsonp_open_array( fd_http_server_t * http,
                  char const *       key ) {
  uchar * q = jsonp_field_start( http, key, 1UL );
  if( FD_UNLIKELY( !q ) ) return;
  *q++ = '[';
  jsonp_field_end( http, q );
}

static inline void
jsonp_close_array( fd_http_server_t * http ) {
  jsonp_strip_trailing_comma( http );
  uchar * q = jsonp_field_start( http, NULL, 2UL );
  if( FD_UNLIKELY( !q ) ) return;
  jsonp_field_end( http, jsonp_put( q, "],", 2UL ) );
}

static inline void
jsonp_ulong( fd_http_server_t * http,
             char const *       key,
             ulong              value ) {
  uchar * q = jsonp_field_start( http, key, 21UL );
  if( FD_UNLIKELY( !q ) ) return;
  q = jsonp_put_ulong( q, value );
  *q++ = ',';
  jsonp_field_end( http, q );
}

static inline void
jsonp_long( fd_http_server_t * http,
            char const *       key,
            long               value ) {
  uchar * q = jsonp_field_start( http, key, 22UL );
  if( FD_UNLIKELY( !q ) ) return;
  q = jsonp_put_long( q, value );
  *q++ = ',';
  jsonp_field_end( http, q );
}

/* jsonp_put_fixed writes value with dp (2 or 4) decimals, byte for
   byte what printf "%.2f"/"%.4f" gives, for finite |value|<1e15 (exact
   128 bit mant*10^dp>>exp, round to nearest even); returns the end of
   the text, or NULL for anything else (caller falls back to printf). */

#define JSONP_FIXED_MAX (22UL) /* -999999999999999.9999 */

static inline uchar *
jsonp_put_fixed( uchar * q,
                 double  value,
                 ulong   dp ) {
  ulong bits = fd_dblbits( value );
  ulong bexp = fd_dblbits_bexp( bits );
  ulong mant = fd_dblbits_mant( bits );
  if( FD_UNLIKELY( bexp==2047UL || !(fabs( value )<1e15) ) ) return NULL;
  long shift;
  if( FD_LIKELY( bexp ) ) { mant |= 1UL<<52; shift = 1075L-(long)bexp; } /* >=3 below 1e15<2^50 */
  else                    shift = 1074L;                                 /* subnormal */
  ulong   pow10 = dp==2UL ? 100UL : 10000UL;
  uint128 s     = (uint128)mant*pow10; /* <2^67 */
  ulong   r     = 0UL;
  if( FD_LIKELY( shift<128L ) ) {
    r = (ulong)(s>>shift);
    uint128 rem  = s-((uint128)r<<shift);
    uint128 half = (uint128)1<<(shift-1L);
    r += (ulong)( (rem>half) | ((rem==half) & (r&1UL)) );
  } /* else s<2^67<=half: rounds to 0 */
  if( bits>>63 ) *q++ = '-';
  q = jsonp_put_ulong( q, r/pow10 );
  *q++ = '.';
  ulong frac = r%pow10;
  if( dp==4UL ) { *q++ = (uchar)('0'+frac/1000UL); *q++ = (uchar)('0'+(frac/100UL)%10UL); }
  *q++ = (uchar)('0'+(frac/10UL)%10UL);
  *q++ = (uchar)('0'+frac%10UL);
  return q;
}

static inline void
jsonp_fixed( fd_http_server_t * http,
             char const *       key,
             double             value,
             ulong              dp ) {
  if( FD_UNLIKELY( http->stage_err ) ) return;
  uchar * q = jsonp_field_start( http, key, JSONP_FIXED_MAX+1UL );
  if( FD_UNLIKELY( !q ) ) return;
  uchar * end = jsonp_put_fixed( q, value, dp );
  if( FD_LIKELY( end ) ) {
    *end++ = ',';
    jsonp_field_end( http, end );
    return;
  }
  /* nan, inf or >=1e15: printf, as before (the reserve above is the
     one printf makes, so nothing about the ring moved) */
  if( FD_LIKELY( key ) ) fd_http_server_printf( http, "\"%s\":%.*f,", key, (int)dp, value );
  else                   fd_http_server_printf( http, "%.*f,", (int)dp, value );
}

static inline void
jsonp_double( fd_http_server_t * http,
              char const *       key,
              double             value ) {
  jsonp_fixed( http, key, value, 2UL );
}

static inline void
jsonp_centi( fd_http_server_t * http,
             char const *       key,
             ushort             value ) {
  uchar * q = jsonp_field_start( http, key, 7UL );
  if( FD_UNLIKELY( !q ) ) return;
  q = jsonp_put_ulong( q, (ulong)value/100UL );
  *q++ = '.';
  *q++ = (uchar)('0'+(value/10U)%10U);
  *q++ = (uchar)('0'+value%10U);
  *q++ = ',';
  jsonp_field_end( http, q );
}

static inline void
jsonp_double_4dp( fd_http_server_t * http,
                  char const *       key,
                  double             value ) {
  jsonp_fixed( http, key, value, 4UL );
}

static inline void
jsonp_ulong_as_str( fd_http_server_t * http,
                    char const *       key,
                    ulong              value ) {
  uchar * q = jsonp_field_start( http, key, 23UL );
  if( FD_UNLIKELY( !q ) ) return;
  *q++ = '"';
  q = jsonp_put_ulong( q, value );
  *q++ = '"';
  *q++ = ',';
  jsonp_field_end( http, q );
}

static inline void
jsonp_long_as_str( fd_http_server_t * http,
                   char const *       key,
                   long               value ) {
  uchar * q = jsonp_field_start( http, key, 24UL );
  if( FD_UNLIKELY( !q ) ) return;
  *q++ = '"';
  q = jsonp_put_long( q, value );
  *q++ = '"';
  *q++ = ',';
  jsonp_field_end( http, q );
}

static inline void
jsonp_string( fd_http_server_t * http,
              char const *       key,
              char const *       value ) {
  ulong value_len = value ? strlen( value ) : 0UL;
  if( FD_UNLIKELY( value && !fd_utf8_verify( value, value_len ) ) ) value = NULL;
  uchar * q = jsonp_field_start( http, key, value ? value_len+3UL : 5UL );
  if( FD_UNLIKELY( !q ) ) return;
  if( FD_LIKELY( value ) ) {
    *q++ = '"';
    /* escape quotemark, reverse solidus, and control chars U+0000
       through U+001F just replace with a space */
    for( ulong i=0UL; i<value_len; i++ ) {
      uchar c = (uchar)value[ i ];
      *q++ = fd_uchar_if( c<0x20 || c=='"' || c=='\\', (uchar)' ', c );
    }
    *q++ = '"';
    *q++ = ',';
  } else {
    q = jsonp_put( q, "null,", 5UL );
  }
  jsonp_field_end( http, q );
}

static inline void
jsonp_bool( fd_http_server_t * http,
            char const *       key,
            int                value ) {
  uchar * q = jsonp_field_start( http, key, 6UL );
  if( FD_UNLIKELY( !q ) ) return;
  q = value ? jsonp_put( q, "true,", 5UL ) : jsonp_put( q, "false,", 6UL );
  jsonp_field_end( http, q );
}

static inline void
jsonp_null( fd_http_server_t * http,
            char const *       key ) {
  uchar * q = jsonp_field_start( http, key, 6UL );
  if( FD_UNLIKELY( !q ) ) return;
  q = key ? jsonp_put( q, " null,", 6UL ) : jsonp_put( q, "null,", 5UL );
  jsonp_field_end( http, q );
}

static inline void
jsonp_text( fd_http_server_t * http,
            char const *       text,
            ulong              len ) {
  uchar * q = jsonp_field_start( http, NULL, len );
  if( FD_UNLIKELY( !q ) ) return;
  jsonp_field_end( http, jsonp_put( q, text, len ) );
}

static inline void
jsonp_open_envelope( fd_http_server_t * http,
                     char const *       topic,
                     char const *       key ) {
  jsonp_open_object( http, NULL );
  jsonp_string( http, "topic", topic );
  jsonp_string( http, "key",   key );
}

static inline void
jsonp_close_envelope( fd_http_server_t * http ) {
  jsonp_close_object( http );
  jsonp_strip_trailing_comma( http );
}

static inline ulong
fd_gui_tile_ordinal( fd_gui_t * gui,
                     ulong      topo_tile_idx ) {
  ulong ordinal = 0UL;
  for( ulong i=0UL; i<gui->summary.tile_cnt; i++ ) {
    ulong idx = gui->summary.tile[ i ];
    if( FD_UNLIKELY( !strncmp( gui->topo->tiles[ idx ].name, "bench", 5UL ) ) ) continue;
    if( FD_LIKELY( idx==topo_tile_idx ) ) return ordinal;
    ordinal++;
  }
  return ULONG_MAX;
}

#endif /* HEADER_fd_src_disco_gui_fd_gui_printf_private_h */
