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
 * Append at most len bytes of str as the body of a JSON string, escaping
 * '"', '\\' and control characters. Stops at the first NUL byte, like the
 * "%.*s" conversion it replaces. Bytes >= 0x80 are copied as is (SDES text
 * is UTF-8 per RFC 3550).
 */
static int json_buf_append_escaped(char *buf, int buf_len, int *pos,
                                   const char *str, int len)
{
    static const char hex[] = "0123456789abcdef";
    int i;

    if (*pos < 0 || *pos >= buf_len)
        return -1;

    for (i = 0; i < len && str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        char esc[6];
        int n = 0;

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
            } else {
                esc[n++] = (char)c;
            }
            break;
        }

        /* keep room for the terminating NUL, as vsnprintf would */
        if (n >= buf_len - *pos)
            return -1;

        memcpy(buf + *pos, esc, (size_t)n);
        *pos += n;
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
  LDEBUG("Parsing compound packet (total of %d bytes)\n", total);

  while(rtcp) {

    pno++;

    switch(rtcp->type) {

      /* SR, sender report */
    case RTCP_SR: {

        if(len < 28) {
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

          if(len < 52) {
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

        if(len < 8) {
            LERR("Malformed RR RTCP - min len must be 8 bytes");
            return -1;
        }

      LDEBUG("#%d RR (201)\n", pno);
      rtcp_rr_t *rr = (rtcp_rr_t*)rtcp;

      if(rr->header.rc > 0) {

          if(len < 32) {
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

      int items;

      rtcp_sdes_t *sdes = (rtcp_sdes_t*)rtcp;
      rtcp_sdes_item_t *end = (rtcp_sdes_item_t *)
                                ((uint32_t *)rtcp + ntohs(rtcp->length) + 1);
      rtcp_sdes_item_t *rsp, *rspn;

      if (json_buf_append(json_buffer, buffer_len, &ret, SDES_REPORT_BEGIN_JSON,
          ntohl(sdes->csrc), sdes->header.rc) < 0)
        return -1;

      rsp = &sdes->item[0];
      if (rsp >= end) break;
      for (items = 0; rsp->type; rsp = rspn ) {
        rspn = (rtcp_sdes_item_t *)((char*)rsp+rsp->len+2);
        if (rspn >= end) {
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
