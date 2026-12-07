__version__ = "0.8.0"

# What this agent understands of the job channel, reported to the server so it never sends something we would refuse.
# 1 = update jobs (0.6.0, 0.7.0); 2 = also long-lived jobs that wait for a maintenance window, restarts, retries.
JOB_LEVEL = 2
