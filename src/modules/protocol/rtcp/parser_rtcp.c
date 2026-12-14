/*
 * $Id$
 *
 *  captagent - Homer capture agent. Modular
 *  Duplicate SIP messages in Homer Encapulate Protocol [HEP] [ipv6 version]
 *
 *  Author: Alexandr Dubovikov <alexandr.dubovikov@gmail.com>
 *  (C) Homer Project 2012-2023 (http://www.sipcapture.org)
 *
 * Homer capture agent is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version
 *
 * Homer capture agent is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 */
#include <stdio.h>
#include <stdarg.h>
#include <captagent/log.h>
#include "parser_rtcp.h"

static int json_buf_append(char *buf, int buf_len, int *pos, const char *fmt, ...)
{
    va_list ap;
    int avail;
    int n;

    if (*pos < 0 || *pos >= buf_len)
        return -1;

    avail = buf_len - *pos;
    va_start(ap, fmt);
    n = vsnprintf(buf + *pos, (size_t)avail, fmt, ap);
    va_end(ap);

    if (n < 0 || n >= avail)
        return -1;

    *pos += n;
    return 0;
}

/*
 * Length of the well-formed UTF-8 sequence at s (RFC 3629, Unicode table 3-7),
 * looking at no more than avail bytes. Returns the sequence length (2-4) when
 * it is valid, otherwise minus the number of bytes to replace with one U+FFFD:
 * the lead byte plus the continuation bytes that were still valid (the
 * "maximal subpart" rule), so a truncated sequence costs one replacement.
 */
static int utf8_sequence(const unsigned char *s, int avail)
{
    unsigned char lo = 0x80, hi = 0xbf;
    int need, i;

    if (s[0] >= 0xc2 && s[0] <= 0xdf) {
        need = 2;
    } else if (s[0] >= 0xe0 && s[0] <= 0xef) {
        need = 3;
        if (s[0] == 0xe0) lo = 0xa0;        /* no overlong forms */
        else if (s[0] == 0xed) hi = 0x9f;   /* no UTF-16 surrogates */
    } else if (s[0] >= 0xf0 && s[0] <= 0xf4) {
        need = 4;
        if (s[0] == 0xf0) lo = 0x90;        /* no overlong forms */
        else if (s[0] == 0xf4) hi = 0x8f;   /* nothing above U+10FFFF */
    } else {
        return -1;                          /* 0x80-0xc1, 0xf5-0xff */
    }

    for (i = 1; i < need; i++) {
        if (i >= avail || s[i] < lo || s[i] > hi)
            return -i;
        lo = 0x80;
        hi = 0xbf;
    }

    return need;
}

/*
 * Append at most len bytes of str as the body of a JSON string. Stops at the
 * first NUL byte, like the "%.*s" conversion it replaces.
 *
 * - '"' and '\\' are escaped, as are control characters and 0x7f
 * - well-formed UTF-8 (SDES text is UTF-8 per RFC 3550) is copied as is
 * - ill-formed UTF-8 becomes \ufffd, so the output is always valid JSON
 */
static int json_buf_append_escaped(char *buf, int buf_len, int *pos,
                                   const char *str, int len)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *s = (const unsigned char *)str;
    int i = 0;

    if (*pos < 0 || *pos >= buf_len)
        return -1;

    while (i < len && s[i] != '\0') {
        unsigned char c = s[i];
        char esc[6];
        int n = 0, used = 1;

        switch (c) {
        case '"':  esc[n++] = '\\'; esc[n++] = '"';  break;
        case '\\': esc[n++] = '\\'; esc[n++] = '\\'; break;
        case '\b': esc[n++] = '\\'; esc[n++] = 'b';  break;
        case '\f': esc[n++] = '\\'; esc[n++] = 'f';  break;
        case '\n': esc[n++] = '\\'; esc[n++] = 'n';  break;
        case '\r': esc[n++] = '\\'; esc[n++] = 'r';  break;
        case '\t': esc[n++] = '\\'; esc[n++] = 't';  break;
        default:
            if (c < 0x20 || c == 0x7f) {
                esc[n++] = '\\'; esc[n++] = 'u';
                esc[n++] = '0';  esc[n++] = '0';
                esc[n++] = hex[c >> 4];
                esc[n++] = hex[c & 0x0f];
            } else if (c < 0x80) {
                esc[n++] = (char)c;
            } else {
                used = utf8_sequence(s + i, len - i);
                if (used > 0) {
                    memcpy(esc, s + i, (size_t)used);
                    n = used;
                } else {
                    used = -used;
                    memcpy(esc, "\\ufffd", 6);
                    n = 6;
                }
            }
            break;
        }

        /* keep room for the terminating NUL, as vsnprintf would */
        if (n >= buf_len - *pos)
            return -1;

        memcpy(buf + *pos, esc, (size_t)n);
        *pos += n;
        i += used;
    }

    buf[*pos] = '\0';
    return 0;
}


int check_rtcp_version (char *packet, int len) {

  if(packet == NULL || len == 0) return -1;

  rtcp_header_t *rtcp = (rtcp_header_t *)packet;

  if(rtcp->version != 2)
    {
      LERR("wrong version\n");
      return -2;
    }

  if(rtcp->type >= RTCP_SR && rtcp->type <= RTCP_SDES) {
    return 1;
  }

  return -3;
}

int check_rtp_version(char *packet, int len) {

  if(packet == NULL || len == 0) return -1;

  rtcp_header_t *rtcp = (rtcp_header_t *)packet;

  if(rtcp->version != 2)
    {
      LERR("wrong version\n");
      return -2;
    }

  return 1;
}


int capt_parse_rtcp(char *packet, int len, char *json_buffer, int buffer_len) {

  // check parameters
  if(packet == NULL || len == 0) return -1;

  rtcp_header_t *rtcp = (rtcp_header_t *)packet;
  int ret = 0, flag = 0;

  ret = snprintf(json_buffer, buffer_len, "{ ");
  if (ret < 0 || ret >= buffer_len)
    return -1;

  int pno = 0, total = len;
  const char *pkt_end = packet + len;
  LDEBUG("Parsing compound packet (total of %d bytes)\n", total);

  while(rtcp) {

    pno++;

    /* the common header must fit in what is left of the packet */
    if(total < (int)sizeof(rtcp_header_t)) break;

    switch(rtcp->type) {

      /* SR, sender report */
    case RTCP_SR: {

        if(total < 28) {
            LERR("Malformed SR RTCP - min len must be 28 bytes");
            return -1;
        }

      LDEBUG("#%d SR (200)\n", pno);
      rtcp_sr_t *sr = (rtcp_sr_t*)rtcp;

      if (json_buf_append(json_buffer, buffer_len, &ret, SENDER_REPORT_JSON,
		      sender_info_get_ntp_timestamp_msw(&sr->si),
		      sender_info_get_ntp_timestamp_lsw(&sr->si),
		      sender_info_get_octet_count(&sr->si),
		      sender_info_get_rtp_timestamp(&sr->si),
		      sender_info_get_packet_count(&sr->si)) < 0)
        return -1;

      if(sr->header.rc > 0) {

          if(total < 52) {
              LERR("Malformed SR RTCP");
              return -1;
          }

	if (json_buf_append(json_buffer, buffer_len, &ret, REPORT_BLOCK_JSON,
			ntohl(sr->ssrc), rtcp->type,
			report_block_get_identifier(&sr->rb[0]),
			report_block_get_high_ext_seq(&sr->rb[0]),
			report_block_get_fraction_lost(&sr->rb[0]),
			report_block_get_interarrival_jitter(&sr->rb[0]),
			report_block_get_cum_packet_loss(&sr->rb[0]),
			report_block_get_last_SR_time(&sr->rb[0]),
			report_block_get_last_SR_delay(&sr->rb[0])) < 0)
          return -1;
      }
      break;
    }
      /* RR, receiver report */
    case RTCP_RR: {

        if(total < 8) {
            LERR("Malformed RR RTCP - min len must be 8 bytes");
            return -1;
        }

      LDEBUG("#%d RR (201)\n", pno);
      rtcp_rr_t *rr = (rtcp_rr_t*)rtcp;

      if(rr->header.rc > 0) {

          if(total < 32) {
              LERR("Malformed RR RTCP");
              return -1;
          }

	if (json_buf_append(json_buffer, buffer_len, &ret, REPORT_BLOCK_JSON,
			ntohl(rr->ssrc),
			rtcp->type,
			report_block_get_identifier(&rr->rb[0]),
			report_block_get_high_ext_seq(&rr->rb[0]),
			report_block_get_fraction_lost(&rr->rb[0]),
			report_block_get_interarrival_jitter(&rr->rb[0]),
			report_block_get_cum_packet_loss(&rr->rb[0]),
			report_block_get_last_SR_time(&rr->rb[0]),
			report_block_get_last_SR_delay(&rr->rb[0])) < 0)
          return -1;
      }
      break;
    }
      /* SDES, source description */
    case RTCP_SDES: {

      LDEBUG("#%d SDES (202)\n", pno);

      /* if not needed send sdes */
      if(!send_sdes) break;

      if(total < 8) {
          LERR("Malformed SDES RTCP");
          return -1;
      }

      int items;

      rtcp_sdes_t *sdes = (rtcp_sdes_t*)rtcp;
      rtcp_sdes_item_t *end = (rtcp_sdes_item_t *)
                                ((uint32_t *)rtcp + ntohs(rtcp->length) + 1);
      rtcp_sdes_item_t *rsp, *rspn;

      /* never trust the RTCP length beyond the captured data */
      if((const char *)end > pkt_end)
        end = (rtcp_sdes_item_t *)pkt_end;

      if (json_buf_append(json_buffer, buffer_len, &ret, SDES_REPORT_BEGIN_JSON,
          ntohl(sdes->csrc), sdes->header.rc) < 0)
        return -1;

      rsp = &sdes->item[0];
      for (items = 0; (const char *)rsp + 2 <= (const char *)end && rsp->type; rsp = rspn ) {
        rspn = (rtcp_sdes_item_t *)((char*)rsp+rsp->len+2);
        if (rspn > end) {
          rsp = rspn;
          break;
        }
        if (json_buf_append(json_buffer, buffer_len, &ret, SDES_REPORT_INFO_BEGIN_JSON,
            rsp->type) < 0 ||
            json_buf_append_escaped(json_buffer, buffer_len, &ret,
            rsp->content, rsp->len) < 0 ||
            json_buf_append(json_buffer, buffer_len, &ret, SDES_REPORT_INFO_END_JSON) < 0)
          return -1;
        items++;
      }
      /* cut , off */
      if (items) ret -= 1;
      if (json_buf_append(json_buffer, buffer_len, &ret, "],") < 0)
        return -1;

      break;
    }
      /* BYE, Goodbye */
    case RTCP_BYE: {

      LDEBUG("#%d BYE (203)\n", pno);
      flag = 1;
      //rtcp_bye_t *bye = (rtcp_bye_t*)rtcp;
      break;
    }
      /* APP, Application-defined */
    case RTCP_APP: {

      LDEBUG("#%d APP (204)\n", pno);
      flag = 1;
      //rtcp_app_t *app = (rtcp_app_t*)rtcp;
      break;
    }

    default:
      break;
    }

    int length = ntohs(rtcp->length);
    if(length == 0) {
      break;
    }

    total -= length*4+4;
    if(total <= 0) {
      LDEBUG("End of RTCP packet\n");
      break;
    }

    rtcp = (rtcp_header_t *)((uint32_t*)rtcp + length + 1);
  }

  /* Bad parsed message or BYE/APP packet */
  if(ret < 10) {
    if(flag == 0) // BAD PARSING
      return -2;
    // else: BYE or APP packet
    return 0;
  }

  /* replace last comma */
  json_buffer[ret-1]='}';

  //ret += snprintf(json_buffer + ret - 1, buffer_len - ret + 1, "}");

  return ret;
}
