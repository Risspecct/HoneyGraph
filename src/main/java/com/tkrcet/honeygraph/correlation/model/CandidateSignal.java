package com.tkrcet.honeygraph.correlation.model;

/** The kind of shared feature value that made two sessions worth comparing. */
public enum CandidateSignal {
    HASSH, FILE_HASH, COMMAND, DOWNLOAD_URL
}
