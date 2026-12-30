#from app import app
#from flask_socketio import SocketIO

#socketio = SocketIO(app)
#socketio.run(app,host='0.0.0.0')

#add parent directory to path so we can import iotivity
import os, sys, time
import argparse
import hmac
import ipaddress
import re
import secrets
import socket
currentdir = os.path.dirname(os.path.realpath(__file__))
parentdir = os.path.dirname(currentdir)
sys.path.append(parentdir)
import signal
import simplejson as json
import threading
import functools
import logging
from types import SimpleNamespace

from flask import Flask, render_template, send_from_directory, request, session, redirect
from flask_socketio import SocketIO, join_room
from iotivity import Iotivity

#hostapd integration
import WPACtrl


#change this for DPP
SSID= "IOT"
PASSWORD = "secureyouriot"

ssid = SSID.encode("utf-8").hex()
password = PASSWORD.encode("utf-8").hex()



def to_json(obj):
    return json.dumps(obj, default=lambda obj: obj.__dict__)

#Directory used by the native library as its storage (see oc_storage_config
#in ../oc_python.c). It is relative to the current working directory and it is
#created at the first start. It contains the private keys of the tool.
STORAGE_DIR = "onboarding_tool_creds"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000

#Random access token, generated at every start and printed to the console.
#The page and the Socket.IO connection require it.
ACCESS_TOKEN = secrets.token_urlsafe(32)

#Canonical UUID as produced by oc_uuid_to_str
UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

#hostapd control interface, set in main for Streamlined Onboarding
wpa = None

app = Flask(__name__)

#Random Flask secret key generated at start, sessions are valid until restart
app.config.update(
    SECRET_KEY=secrets.token_bytes(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=True,
)
#Socket.IO accepts only same origin connections (default of python-engineio)
socketio = SocketIO(app, async_mode='threading')

def is_valid_token(token):
    if not isinstance(token, str):
        return False
    return hmac.compare_digest(token.encode('utf-8'), ACCESS_TOKEN.encode('utf-8'))

def is_authenticated():
    return session.get('authenticated') is True

@app.before_request
def check_authentication():
    token = request.args.get('token')
    if is_authenticated():
        if token is None:
            return None
    elif token is None or not is_valid_token(token):
        return ('Unauthorized: open the URL with the access token printed on the console of obt_web.py\n',
                401, {'Content-Type': 'text/plain; charset=utf-8'})
    else:
        session.clear()
        session['authenticated'] = True
    #Remove the token from the address bar and history, the response with the token is not cached
    response = redirect(request.path)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

#Socket.IO sessions which passed the authentication in the connect handler
AUTHENTICATED_SIDS = set()
AUTHENTICATED_SIDS_LOCK = threading.Lock()
AUTHENTICATED_ROOM = 'authenticated'

@socketio.on('connect')
def handle_connect(auth=None):
    if is_authenticated() or (isinstance(auth, dict) and is_valid_token(auth.get('token'))):
        with AUTHENTICATED_SIDS_LOCK:
            AUTHENTICATED_SIDS.add(request.sid)
        #broadcasts go only to this room, so a refused or unauthenticated client gets no device data
        join_room(AUTHENTICATED_ROOM)
        return True
    #returning False refuses the connection in all versions of Flask-SocketIO
    return False

@socketio.on('disconnect')
def handle_disconnect(*args):
    with AUTHENTICATED_SIDS_LOCK:
        AUTHENTICATED_SIDS.discard(request.sid)

def authenticated_only(f):
    """An event of a Socket.IO session that did not pass the authentication is ignored."""
    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        with AUTHENTICATED_SIDS_LOCK:
            authenticated = request.sid in AUTHENTICATED_SIDS
        if not authenticated:
            return None
        return f(*args, **kwargs)
    return wrapped

class RedactTokenFilter(logging.Filter):
    """Removes the access token from the request log."""
    def filter(self, record):
        record.msg = re.sub(r'token=[^\s&"]+', 'token=<redacted>', str(record.msg))
        if record.args:
            record.args = tuple(re.sub(r'token=[^\s&"]+', 'token=<redacted>', a) if isinstance(a, str) else a for a in record.args)
        return True

logging.getLogger('werkzeug').addFilter(RedactTokenFilter())

def is_valid_uuid(uuid):
    return isinstance(uuid, str) and UUID_RE.match(uuid) is not None

@app.route('/')
def sessions(methods=['GET','POST']):
    return render_template('index.html')

#DPP URI: "DPP:" followed by printable characters without whitespace
DPP_URI_RE = re.compile(r'^DPP:[\x21-\x7e]{1,1024}$')

#DPP listener
@app.route('/dpp',methods=['POST'])
def handle_dpp():
    if wpa is None:
        return ('Streamlined Onboarding is not enabled\n', 503)
    dpp = request.get_data(as_text=True).strip()
    if DPP_URI_RE.match(dpp) is None:
        return ('Invalid DPP URI\n', 400)
    print(dpp)
    ret = wpa.request('DPP_CONFIGURATOR_ADD')
    print(ret)
    dpp_ret = wpa.request("DPP_QR_CODE " + dpp)
    print(dpp_ret)
    dpp_auth_ret = wpa.request("DPP_AUTH_INIT peer=1 conf=sta-psk configurator=1 ssid="+ssid+" pass="+password)
    print(dpp_auth_ret)
    return ('',200)

@app.route('/include/<path:path>')
def send_js(path):
    print("path:{}".format(path))
    return send_from_directory('include', path)

"""
Listen for incoming connections from website
Discover unowned, owned then resources
"""
@socketio.on('discover_devices')
@authenticated_only
def handle_event(data):
    #print("Discover Unowned Devices"+data);
    #The UUID is provided by the device, only devices with a canonical UUID are used
    unowned_devices_array = [d for d in my_iotivity.discover_unowned() if is_valid_uuid(d.uuid)]
    socketio.emit('device_discovery',to_json(unowned_devices_array), to=AUTHENTICATED_ROOM)
    for device in unowned_devices_array:
        resources_array = my_iotivity.discover_resources(device.uuid)
        #my_iotivity.get_doxm(device.uuid)
        socketio.emit('resource_discovery',to_json(resources_array), to=AUTHENTICATED_ROOM)
    #print("Discover Owned Devices X"+data);
    owned_devices_array = [d for d in my_iotivity.discover_owned() if is_valid_uuid(d.uuid)]
    socketio.emit('device_discovery',to_json(owned_devices_array), to=AUTHENTICATED_ROOM)
    for device in owned_devices_array:
        resources_array = my_iotivity.discover_resources(device.uuid)
        #my_iotivity.get_doxm(device.uuid)
        socketio.emit('resource_discovery',to_json(resources_array), to=AUTHENTICATED_ROOM)


@socketio.on('onboard_device')
@authenticated_only
def handle_onboard(data):
    print("Onboard Device:{}".format(data))
    device = json.loads(data, object_hook=lambda d: SimpleNamespace(**d))
    onboard_device = my_iotivity.onboard_device(device)

@socketio.on('request_random_pin')
@authenticated_only
def handle_random_pin_request(data):
    print("Random PIN:{}".format(data))
    device = json.loads(data, object_hook=lambda d: SimpleNamespace(**d))
    random_pin_ret = my_iotivity.request_random_pin(device)
    socketio.emit('random_pin_request_return',to_json(random_pin_ret), to=AUTHENTICATED_ROOM)

@socketio.on('offboard_device')
@authenticated_only
def handle_offonboard(data):
    print("Offboard Device:{}".format(data))
    onboard_device = my_iotivity.offboard_device(data)

@socketio.on('provision_credentials')
@authenticated_only
def handle_pairwise(data):
    print("Provision Pairwise Device:{}".format(data))
    credentials = json.loads(data, object_hook=lambda d: SimpleNamespace(**d))
    for target in credentials.target_devices:
        print("Provision Pairwise Source Device:{} Target Device:{}".format(credentials.source_device,target))
        provision = my_iotivity.provision_pairwise(target,credentials.source_device)

@socketio.on('provision_ace')
@authenticated_only
def handle_pairwise(data):
    print("Provision ACE:{}".format(data))
    ace = json.loads(data, object_hook=lambda d: SimpleNamespace(**d))
    crudn = "|".join(ace.crudn)
    if ace.href is None:
        href = ""
    else:
        href = ace.href
    print(href)
    for subject in ace.subjects:
        provision = my_iotivity.provision_ace(ace.target_device,str(subject),str(href),crudn)

@socketio.on('discover_diplomats')
@authenticated_only
def discover_diplomats(data):
    diplomat = my_iotivity.discover_diplomats()
    print("Diplomat:{}".format(to_json(diplomat)))
    socketio.emit('discover_diplomats',to_json(diplomat), to=AUTHENTICATED_ROOM)

@socketio.on('set_diplomat_observe')
@authenticated_only
def diplomat_set_observe(state):
    diplomat = my_iotivity.diplomat_set_observe(state)
    socketio.emit('diplomat_state',to_json(diplomat), to=AUTHENTICATED_ROOM)

@socketio.on('send_command')
@authenticated_only
def send_command(uuid,device_type,command,resource,value):
    #print("Device:{},Device Type:{},Command:{},Resource:{},Value:{}".format(uuid,device_type,command,resource,value))
    ret = my_iotivity.client_command(uuid,device_type,command,resource,value)

@socketio.on('get_obt_uuid')
@authenticated_only
def get_obt_uuid():
    uuid = my_iotivity.get_obt_uuid()
    print(uuid)
    socketio.emit('obt_uuid',to_json({"uuid":uuid}), to=AUTHENTICATED_ROOM)

@socketio.on('disocnnect')
@authenticated_only
def send_disconnect():
    print("diconnected")

#@socketio.event
#def connect():
#    global thread
#    with thread_lock:
#        if thread is None:
#            thread = socketio.start_background_task(background_thread)
#    socketio.emit('my_response', {'data': 'Connected', 'count': 0})

def is_loopback_host(host):
    """True if every address of the host is a loopback address (a host name is resolved)."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addresses = {info[4][0] for info in infos}
    return len(addresses) > 0 and all(ipaddress.ip_address(a.split('%')[0]).is_loopback for a in addresses)

def parse_args():
    parser = argparse.ArgumentParser(description='OCF web onboarding tool (sample, for development only)')
    parser.add_argument('--host', default=os.environ.get('OBT_WEB_HOST', DEFAULT_HOST),
                        help='address to listen on (default: env OBT_WEB_HOST or {})'.format(DEFAULT_HOST))
    parser.add_argument('--port', type=int, default=os.environ.get('OBT_WEB_PORT', str(DEFAULT_PORT)),
                        help='port to listen on (default: env OBT_WEB_PORT or {})'.format(DEFAULT_PORT))
    return parser.parse_args()

if __name__ == '__main__':
    args = parse_args()

    if not is_loopback_host(args.host):
        print("WARNING: listening on non-loopback address {}: the onboarding tool is reachable "
              "from the network. Anyone with the access token can control the devices owned "
              "by this tool.".format(args.host), file=sys.stderr)

    #Storage of the native library, created at the first start
    os.makedirs(STORAGE_DIR, mode=0o700, exist_ok=True)

    #Uncomment for Streamlined Onboarding initiate hostapd socket
    #wpa = WPACtrl.WPACtrl("/var/run/hostapd/wlan1")
    #wpa.attach()


    #debug = ['resources']
    debug = []
    my_iotivity = Iotivity(debug=debug)
    signal.signal(signal.SIGINT, my_iotivity.sig_handler)

    url_host = args.host
    if url_host in ('0.0.0.0', '::'):
        url_host = 'localhost'
    elif ':' in url_host:
        url_host = '[{}]'.format(url_host)
    print("Open the onboarding tool at: https://{}:{}/?token={}".format(url_host, args.port, ACCESS_TOKEN), flush=True)

    #Secure Self-signed (required for camera) See README for cert
    #The reloader is disabled: it would start the tool twice with different tokens
    socketio.run(app, host=args.host, port=args.port, debug=False, use_reloader=False, ssl_context=('cert.pem', 'key.pem'))
