# Privacy, Pseudonymization, and Governance — HEIAuthRisk

## 1. Terminology

HEIAuthRisk is **pseudonymized**. Stable identifiers allow events from the same actor to be linked throughout the observed period. No claim is made that reidentification is impossible.

## 2. Pseudonymization Method

Every identifier is computed as `HMAC-SHA256(institution_key, namespace || 0x1F || value)` and truncated (16 hex characters for actors and networks, 32 for events).

- **Secret key ("salt").** Each institution has its own secret key of at least 32 characters. Keys are kept only in restricted storage and are never distributed. Without the key, a pseudonym cannot be recomputed from a known e-mail or IP address.
- **Domain separation.** Each identifier type (`actor`, `network`, `actor_network`, `event`, `institution`) uses its own namespace, so the same source value never yields the same pseudonym in two fields.
- **Key rotation.** v1.0.1 was generated with new keys. Its pseudonyms cannot be linked to those of v1.0, and future releases use different keys again.
- **Extraction.** The extraction script hashes e-mail and IP with HMAC-SHA256 and a separate secret salt (`ANON_SALT`) before anything is written to disk.

## 3. Public Identifiers

`actor_pseudo_id` links events from the same actor without publishing the original identifier.

`actor_network_id` is deliberately **actor-scoped**. The same actor using the same network receives the same identifier; the same source address used by different actors does not produce a comparable public identifier. This design preserves the ability to study intra-actor network novelty, change, and diversity without publishing a key for identifying shared networks across users.

`actor_network_id` is not a synthetic IP address and must not be used for geolocation, ASN, reputation, or routing.

## 4. Restricted Information

The restricted schema adds the exact timestamp, pseudonymized institution, `network_pseudo_id`, city, and geographic coordinates, as well as apparent distance and speed between consecutive events.

`network_pseudo_id` is institution-scoped and can identify the same network source across actors, which is why it remains under controlled access.

## 5. Geography

The public dataset preserves `ip_country` and derives `continent` deterministically from the country. Rare countries are not replaced with `Other` in the CSV; grouping may be performed only during analysis.

City and coordinates remain restricted. IP geolocation is an estimate of the network source and not confirmation of a person's physical location.

## 6. Temporality

The public timestamp is generalized to the UTC hour. The exact timestamp remains restricted. Therefore, some features based on seconds/milliseconds are usable in the public dataset but cannot be fully reconstructed from the other public columns.

## 7. Governance

The dataset must be used strictly for academic research, in accordance with the distribution license. Restricted data may be considered for controlled access subject to a justified scientific purpose, privacy assessment, and applicable institutional requirements.
