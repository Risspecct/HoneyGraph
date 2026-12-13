package com.tkrcet.honeygraph.correlation.model;

/**
 * One event of a reconstructed session.
 *
 * @param at     epoch milliseconds
 * @param type   Cowrie event id
 * @param detail command, URL, hash ... Never contains a plaintext password.
 */
public record TimelineEvent(long at, String type, String detail) {
}
