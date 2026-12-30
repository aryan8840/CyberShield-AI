
import time

from collections import defaultdict, deque
from threading import Lock


class RateLimiter:

    def __init__(self):

        self.requests = defaultdict(deque)

        self.lock = Lock()

    def allow_request(self, key, limit, window):

        with self.lock:

            current_time = time.monotonic()

            history = self.requests[key]

            while history and (
                current_time - history[0] >= window
            ):
                history.popleft()

            if len(history) >= limit:
                return False

            history.append(current_time)

            return True


rate_limiter = RateLimiter()


if __name__ == "__main__":

    for i in range(1, 9):

        allowed = rate_limiter.allow_request(
            key="test_client",
            limit=5,
            window=60
        )

        if allowed:
            print(f"Request {i}: ALLOWED")

        else:
            print(f"Request {i}: BLOCKED")
