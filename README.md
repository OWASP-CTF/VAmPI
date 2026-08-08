# VAmPI
**The Vulnerable API** *(Based on OpenAPI 3)*
![vampi](https://i.imgur.com/zR0quKf.jpg)

[![Docker Image CI](https://github.com/erev0s/VAmPI/actions/workflows/docker-image.yml/badge.svg)](https://github.com/erev0s/VAmPI/actions/workflows/docker-image.yml) ![Docker Pulls](https://img.shields.io/docker/pulls/erev0s/vampi)


VAmPI is a vulnerable API made with Flask and it includes vulnerabilities from the OWASP top 10 vulnerabilities for APIs. It was created as I wanted a vulnerable API to evaluate the efficiency of tools used to detect security issues in APIs. It includes a switch on/off to allow the API to be vulnerable or not while testing. This allows to cover better the cases for false positives/negatives. VAmPI can also be used for learning/teaching purposes. You can find a bit more details about the vulnerabilities in [erev0s.com](https://erev0s.com/blog/vampi-vulnerable-api-security-testing/).


#### Features
 - Based on OWASP Top 10 vulnerabilities for APIs.
 - OpenAPI3 specs and Postman Collection included.
 - Global switch on/off to have a vulnerable environment or not.
 - Token-Based Authentication (Adjust lifetime from within app.py)
 - Available Swagger UI to directly interact with the API

VAmPI's flow of actions is going like this: an unregistered user can see minimal information about the dummy users included in the API. A user can register and then login to be allowed using the token received during login to post a book. For a book posted the data accepted are the title and a secret about that book. Each book is unique for every user and only the owner of the book should be allowed to view the secret.

A quick rundown of the actions included can be seen in the following table:

| **Action** |            **Path**           |                     **Details**                    |
|:----------:|:-----------------------------:|:--------------------------------------------------:|
|     GET    |           /createdb           | Creates and populates the database with dummy data |
|     GET    |               /               |                     VAmPI home                     |
|     GET    |               /me             |           Displays the user that is logged in       |
|     GET    |           /users/v1           |      Displays all users with basic information     |
|     GET    |        /users/v1/_debug       |         Displays all details for all users         |
|    POST    |       /users/v1/register      |                  Register new user                 |
|    POST    |        /users/v1/login        |                   Login to VAmPI                   |
|     GET    |      /users/v1/{username}     |              Displays user by username             |
|   DELETE   |      /users/v1/{username}     |       Deletes user by username (Only Admins)       |
|     PUT    |   /users/v1/{username}/email  |             Update a single users email            |
|     PUT    | /users/v1/{username}/password |                Update users password               |
|     GET    |           /books/v1           |                 Retrieves all books                |
|    POST    |           /books/v1           |                    Add new book                    |
|     GET    |        /books/v1/{book}       |      Retrieves book by title along with secret     |

For more details you can either run VAmPI and visit `http://127.0.0.1:5000/ui/` or use a service like the [swagger editor](https://editor.swagger.io) supplying the OpenAPI specification which can be found in the directory `openapi_specs`.


#### List of Vulnerabilities — all fixed on this branch

This fork is a **patched** VAmPI. Every vulnerability below has been remediated
against [OWASP Top 10 2025](https://owasp.org/Top10/2025/), and the fixes apply
**regardless of the `vulnerable` flag** — the `if vuln:` branches that used to
select the insecure code path were deleted rather than merely defaulted off, so
`vulnerable=1` and `vulnerable=0` now behave identically.

| Original vulnerability | OWASP 2025 | Fix |
|---|---|---|
| SQLi Injection | A05 Injection | `User.get_user` is parameterised ORM only; the raw f-string query is gone |
| Unauthorized Password Change | A01 Broken Access Control | `PUT /users/v1/{username}/password` returns 403 unless the path matches the token subject |
| Broken Object Level Authorization | A01 Broken Access Control | `GET /books/v1/{title}` scopes the lookup to the caller |
| Mass Assignment | A01 Broken Access Control | `admin` is never read from the request body, and the schema rejects unknown properties |
| Excessive Data Exposure through debug endpoint | A01 / A04 | `GET /users/v1/_debug` requires an admin token and never returns passwords |
| User and Password Enumeration | A07 Authentication Failures | Login and registration return one indistinguishable response; failed logins do equal-cost hashing so latency does not leak either |
| RegexDOS (Denial of Service) | A06 Insecure Design | The catastrophically backtracking email regex is replaced with a linear pattern over a length-capped input |
| Lack of Resources & Rate Limiting | A06 Insecure Design | Dependency-free throttling on two levels: a per-`(client, path)` ceiling applied to **every** endpoint via a `before_request` hook, plus tighter credential buckets keyed per `(client, username)`. Login counts **failures only** for its own bucket and is checked **before** any lookup or password hashing, so an over-budget guess is refused without the work being done |
| JWT authentication bypass via weak signing key | A02 / A04 | `SECRET_KEY` comes from the `secret_key` env var, otherwise a fresh `secrets.token_hex(32)` per process |

Additional issues found and fixed during the same audit:

 - **JSON injection (A05)** — `error_message_helper` and `User.__repr__` built JSON by string concatenation, so a username or validation message containing `"` could inject fields. Both use `json.dumps` now.
 - **Framework-level auth bypass (A07)** — `x-bearerInfoFunc` returned a truthy `{'error': ...}` for invalid and expired tokens, which connexion reads as a successful authentication. `decode_auth_token` now returns `None`. The `Bearer` scheme is also verified rather than assumed.
 - **Plaintext password storage (A04)** — passwords are hashed with `werkzeug.security`.
 - **Werkzeug debugger enabled (A02)** — `debug` is off unless `flask_debug=1`, and the container no longer runs as root.
 - **Swallowed exceptions (A10)** — bare `except:` clauses are narrowed, `encode_auth_token` no longer returns the exception object as the token, handlers guard against a valid token for a deleted account, and unhandled errors return a generic JSON 500 instead of a traceback.
 - **No security logging (A09)** — authentication outcomes, authorization denials, throttling and database resets are logged to stdout. Passwords, tokens and the signing key never are.
 - **Unpinned/outdated dependencies (A03)** — every requirement is pinned exactly, including the previously floating `swagger-ui-bundle` and transitive `werkzeug`, and the base image is pinned by digest.

**Known residual risks**, all deliberate:

 - `GET /users/v1` still lists every username and email address anonymously, and
   `GET /users/v1/{username}` still answers 200 vs 404. That is upstream's
   documented behaviour — "an unregistered user can see minimal information
   about the dummy users" — so removing it would drop a documented feature
   rather than fix a regression. It does mean account existence stays
   discoverable, and the login/registration hardening above should be read as
   defence in depth rather than as a complete anti-enumeration story.
 - Refusing further login attempts necessarily also refuses the real owner of
   that account while the window is open. The `(client address, username)` key
   keeps the blast radius to one account from one address, and the window is
   30 seconds, but a client that brute-forces an account and then immediately
   needs to log into it will see 429.
 - The per-`(client, path)` ceiling is not account-aware, so a flood against an
   endpoint briefly refuses everyone sharing that source address. Its window is
   5 seconds to bound the collateral, and the ceiling sits well above any burst
   the ordinary request flows produce. `/` and `/createdb` are exempt because
   they are boot-critical, as are the Swagger UI's static assets.

 - `GET /createdb` is still unauthenticated, so anyone can reset the database. The CTF scorer seeds through this endpoint before it holds any credentials, so requiring a token would break the boot sequence. The reset is logged.
 - `connexion` is held at 2.14.2, its last 2.x release, which caps `flask<2.3` and `werkzeug<2.3`. Moving past those means migrating to connexion 3.x, a breaking ASGI rewrite. The endpoints here parse JSON only and never touch `request.form`/`request.files`, so the multipart parsing issue in Werkzeug 2.2.x is not reachable.



 ## Run it
It is a Flask application so in order to run it you can install all requirements and then run the `app.py`.
To install all requirements simply run `pip3 install -r requirements.txt` and then `python3 app.py`.

Or if you prefer you can also run it through docker or docker compose.

 #### Run it through Docker

 - Available in [Dockerhub](https://hub.docker.com/r/erev0s/vampi)
~~~~
docker run -p 5000:5000 erev0s/vampi:latest
~~~~

[Note: if you run Docker on newer versions of the MacOS, use `-p 5001:5000` to avoid conflicting with the AirPlay Receiver service. Alternatively, you could disable the AirPlay Receiver service in your System Preferences -> Sharing settings.]

  #### Run it through Docker Compose
`docker-compose` contains two instances, one instance with the secure configuration on port 5001 and another with insecure on port 5002:
~~~~
docker-compose up -d
~~~~

## Available Swagger UI :rocket:
Visit the path `/ui` where you are running the API and a Swagger UI will be available to help you get started!
~~~~
http://127.0.0.1:5000/ui/
~~~~

## Customizing token timeout and vulnerable environment or not

> **On this branch the `vulnerable` switch no longer changes behaviour.** The
> insecure code paths were removed, so the application is secure at both `0` and
> `1`. The variable is kept only so `GET /` keeps reporting the same field.
> Two further environment variables were added: `secret_key` (the JWT signing
> key — generated per process if unset) and `flask_debug` (`1` re-enables the
> Werkzeug debugger for local work; it is off by default).

If you would like to alter the timeout of the token created after login or if you want to change the environment **not** to be vulnerable then you can use a few ways depending how you run the application.

 - If you run it like normal with `python3 app.py` then all you have to do is edit the `alive` and `vuln` variables defined in the `app.py` itself. The `alive` variable is measured in seconds, so if you put `100`, then the token expires after 100 seconds. The `vuln` variable is like boolean, if you set it to `1` then the application is vulnerable, and if you set it to `0` the application is not vulnerable.
 - If you run it through Docker, then you must either pass environment variables to the `docker run` command or edit the `Dockerfile` and rebuild. 
   - Docker run example: `docker run -d -e vulnerable=0 -e tokentimetolive=300 -p 5000:5000 erev0s/vampi:latest`
     - One nice feature to running it this way is you can startup a 2nd container with `vulnerable=1` on a different port and flip easily between the two.

   - In the Dockerfile you will find two environment variables being set, the `ENV vulnerable=1` and the `ENV tokentimetolive=60`. Feel free to change it before running the docker build command.


## Frequently asked questions
 - **There is a database error upon reaching endpoints!**
   - Make sure to issue a request towards the endpoint `/createdb` in order to populate the database.

 [Picture from freepik - www.freepik.com](https://www.freepik.com/vectors/party)

