package com.tkrcet.honeygraph.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Pushes live attacks and alerts to connected dashboards over Server-Sent Events. */
@Service
public class LiveStreamService {

    private static final Logger log = LoggerFactory.getLogger(LiveStreamService.class);

    private final List<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    public SseEmitter subscribe() {
        SseEmitter emitter = new SseEmitter(0L);
        emitters.add(emitter);
        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(e -> emitters.remove(emitter));
        send(emitter, "hello", "connected");
        return emitter;
    }

    public void publish(String event, Object payload) {
        for (SseEmitter emitter : emitters) {
            send(emitter, event, payload);
        }
    }

    public int subscribers() {
        return emitters.size();
    }

    @Scheduled(fixedRate = 20_000)
    void keepAlive() {
        publish("ping", System.currentTimeMillis());
    }

    private void send(SseEmitter emitter, String event, Object payload) {
        try {
            emitter.send(SseEmitter.event().name(event).data(payload));
        } catch (IOException | IllegalStateException e) {
            emitters.remove(emitter);
            log.trace("Dropped SSE subscriber: {}", e.getMessage());
        }
    }
}
