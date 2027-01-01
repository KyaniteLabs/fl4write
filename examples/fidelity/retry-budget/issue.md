# Bounded retries for the billing HTTP client

## Problem

The billing client calls the upstream invoice service once and gives up on 429 and 503. One blip fails the whole nightly batch.

## Requirements

- The HTTP client must retry on 429 and 503 with exponential backoff.
- Retries must respect the `Retry-After` header when the upstream sends one.
- A retry budget must cap attempts at `max_retries` per call (default 3).
- The client should log every retry at warning level with the attempt number.
- New configuration must live under the existing `http` section.
- A `retry_total` counter must be exported for monitoring.
- Out of scope: changes to the webhooks sender.

## Notes

Ask before changing the public signature. The retry history is in the runbook.
