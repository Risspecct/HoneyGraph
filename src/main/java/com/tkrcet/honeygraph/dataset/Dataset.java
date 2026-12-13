package com.tkrcet.honeygraph.dataset;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;

/** One entry of the import history. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record Dataset(String id, String fileName, long sizeBytes, String sha256, Instant uploadedAt,
                      String uploadedBy, String jobId) {

    Dataset withSha256(String value) {
        return new Dataset(id, fileName, sizeBytes, value, uploadedAt, uploadedBy, jobId);
    }
}
