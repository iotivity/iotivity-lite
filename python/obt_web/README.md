# OCF Web Onboarding Tool

**_NOTE_** This is a sample tool for development and demonstrations. It is not
intended for production use.

## Security

- The tool listens on `127.0.0.1` (port 5000) by default. Use `--host`
  (or the `OBT_WEB_HOST` environment variable) and `--port` (or `OBT_WEB_PORT`)
  to change it. Listening on a non-loopback address makes the tool reachable from
  the network and a warning is printed.
- At every start the tool generates a random access token and prints the URL with
  the token to the console, e.g. `https://127.0.0.1:5000/?token=...`. Open this URL
  in the browser; the token is exchanged for a session cookie. The page, all HTTP
  routes and the Socket.IO connection require the token. Anyone with the token can
  control the devices owned by the tool, do not share it. A restart invalidates the
  token and all sessions.
- The Flask secret key is generated randomly at every start; the `secret` file and
  `gen_flask_key.py` were removed.
- The state of the tool (its identity, keys and credentials) is stored in
  `onboarding_tool_creds` in the current working directory. The directory is created
  at the first start and must not be committed or shared.
- Earlier versions of the repository contained a populated `onboarding_tool_creds`
  directory and a `secret` file with a fixed Flask key. These keys are published and
  must be considered compromised: delete any copy of `onboarding_tool_creds` taken
  from the repository (and reset the devices onboarded with it) so that the tool
  generates a new state.



# Create python virtual environement

python3 -m venv ~/ocf

# Activate virtual environment

cd ~/ocf

source bin/activate


# Install pre-requisites
**_NOTE_** for running the web page in secure mode
On raspberry PI (needed by numpy)
sudo apt install libatlas3-base

pip install -r requirements.txt

**_NOTE_** for running the web page in secure mode

apt-get install openssl

# Build Shared Library

cd ~/iotivity/python

./build\_so.sh

# Runnning the OBT
cd ~/iotivity-lite/python/obt_web/

openssl req -x509 -newkey rsa:4096 -nodes -out cert.pem -keyout key.pem -days 365

python obt_web.py

To listen on another address (the tool is then reachable from the network):

python obt_web.py --host 192.168.1.10 --port 5000

# View OBT Web
Open the URL with the access token printed to the console by `obt_web.py`, e.g.

https://127.0.0.1:5000/?token=TOKEN


# TODO

1. ~~Check for OBT creds and do not start a new OBT every time~~
2. Clean up Javascript
3. Seperate Javascript into seperate file
4. Make all javascript local
5. OTM selection
6. ~~Resources dictionary is currently using the unowned uuid.  Needs to be the ownned UUID~~
7. Finish simple client
8. ~~Finish ACL editing~~
9. ~~Implement threading events for resourcelist (need to wait until resources are populated)~~
10. ~~Fix duplicates in Device array~~
11. Retrieve ACES update UI



