from config import vuln_app
import os

'''
 The vulnerable code paths this flag used to select have been removed - every
 handler now takes the secure path regardless of its value. It is kept only so
 `GET /` keeps reporting the same field it always has.
'''


def int_env(name, default):
    # A10: a non-numeric env var used to crash the process at import time.
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


vuln = int_env('vulnerable', 1)
# token alive for how many seconds?
alive = int_env('tokentimetolive', 60)

# A02: the Werkzeug debugger is a remote code execution primitive and leaks
# tracebacks, so it stays off unless explicitly switched on for local work.
debug_mode = os.getenv('flask_debug', '0') == '1'


# start the app with port 5000
if __name__ == '__main__':
    vuln_app.run(host='0.0.0.0', port=5000, debug=debug_mode)
