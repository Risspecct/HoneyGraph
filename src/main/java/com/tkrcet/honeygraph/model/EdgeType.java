package com.tkrcet.honeygraph.model;

/** Attacker actions and entity relations, represented as graph edges. */
public enum EdgeType {
    ATTACKED,          // IP -> HONEYPOT
    TARGETED,          // IP -> SERVICE
    EXPOSES,           // HONEYPOT -> SERVICE
    USED_TECHNIQUE,    // IP -> TECHNIQUE
    DOWNLOADED,        // IP -> MALWARE
    HOSTED_ON,         // MALWARE -> URL
    LOCATED_IN,        // IP -> COUNTRY
    BELONGS_TO,        // IP -> ASN
    TRIED_CREDENTIAL,  // IP -> CREDENTIAL
    REQUESTED          // IP -> URL, when no file hash was captured for the download
}
