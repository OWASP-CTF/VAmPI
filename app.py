from config import vuln_app
import os

'''
 CTF hardening: vulnerabilities are patched in source regardless of the
 legacy vulnerable= env toggle. Keep the flag for compatibility but default
 secure behavior in API handlers.
'''
vuln = 0
# token alive for how many seconds?
alive = int(os.getenv('tokentimetolive', 60))


# start the app with port 5000; debug disabled in hardened build
if __name__ == '__main__':
    vuln_app.run(host='0.0.0.0', port=5000, debug=False)
