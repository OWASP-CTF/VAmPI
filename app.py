from config import vuln_app
import os

'''
 Decide if you want to server a vulnerable version or not!
 DO NOTE: some functionalities will still be vulnerable even if the value is set to 0
          as it is a matter of bad practice. Such an example is the debug endpoint.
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


# start the app with port 5000 and debug on!
if __name__ == '__main__':
    vuln_app.run(host='0.0.0.0', port=5000, debug=True)
