/**
 * Where a visit came from, as SQL over `visits v`. Worked out when read, not when saved, so it
 * also covers visits stored before this existed (their target has always kept utm_* values).
 *
 * - A visit is tagged when its own URL carries utm_* parameters, or when its Referer is a page of
 *   this site that does: a tagged page's own JavaScript submission arrives that way.
 * - Otherwise the source is the referring site, unless that is this site itself.
 *
 * All of it is chosen by the visitor: anyone can send any tag or Referer.
 */

const REFERRER_HOST = `nullif(lower(regexp_replace(substring(v.referrer from '^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)'), '^.*@', '')), '')`;
const utm = (name: string) => `nullif(lower(substring(s.tagged from '(?i)[?&;]utm_${name}=([^&;#]*)')), '')`;

/** LATERAL join giving `src.source`, `src.medium`, `src.campaign` and `src.source_type` ('tag', 'referrer' or NULL). */
export const TRAFFIC_SOURCE_JOIN = `
  CROSS JOIN LATERAL (SELECT ${REFERRER_HOST} AS ref_host) r
  CROSS JOIN LATERAL (SELECT
    CASE WHEN v.target ~* '[?&;]utm_(source|medium|campaign)=[^&;#]' THEN v.target
         WHEN r.ref_host = lower(v.host) AND v.referrer ~* '[?&;]utm_(source|medium|campaign)=[^&;#]' THEN v.referrer END AS tagged,
    CASE WHEN r.ref_host IS DISTINCT FROM lower(v.host) THEN r.ref_host END AS outside_host) s
  CROSS JOIN LATERAL (SELECT
    CASE WHEN s.tagged IS NOT NULL THEN ${utm("source")} ELSE s.outside_host END AS source,
    ${utm("medium")} AS medium, ${utm("campaign")} AS campaign,
    CASE WHEN s.tagged IS NOT NULL THEN 'tag' WHEN s.outside_host IS NOT NULL THEN 'referrer' END AS source_type) src`;
