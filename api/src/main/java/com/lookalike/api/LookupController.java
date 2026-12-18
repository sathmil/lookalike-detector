package com.lookalike.api;

import java.util.Map;

import org.springframework.dao.DataAccessException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** The API's two addresses: POST /v1/lookup and GET /health. */
@RestController
class LookupController {

    record LookupRequest(String hostname) {}

    private final FlagRepository flags;

    LookupController(FlagRepository flags) {
        this.flags = flags;
    }

    // POST, not GET: the hostname travels in the request body, which access logs don't normally record
    @PostMapping("/v1/lookup")
    ResponseEntity<?> lookup(@RequestBody LookupRequest request) {
        String host = Hostnames.clean(request.hostname());
        if (host == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "send a hostname, like example.com"));
        }
        return ResponseEntity.ok(flags.find(host));
    }

    @GetMapping("/health")
    Map<String, String> health() {
        flags.ping();
        return Map.of("status", "ok");
    }

    /** Runs when a database call above fails: 503 means "temporarily unavailable, try again". */
    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<Map<String, String>> databaseDown() {
        return ResponseEntity.status(503).body(Map.of("error", "database unavailable"));
    }
}