#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_freeradius_user

short_description: Manage the users of FreeRADIUS

version_added: "0.1.0"

description:
  - Manage the entries of Services > FreeRADIUS > Users, the users that FreeRADIUS authenticates, with a password or a one-time
    password (OTP).
  - A user is found by its O(username). The module fails when more than one user has it, which the web GUI allows.
  - The freeradius3 package must be installed.
  - Omitted options preserve the settings of an existing user, its password, OTP secret and PIN included. A new user gets the
    defaults of the web GUI.
  - The checks are those of the web GUI, plus a few that keep the configuration of FreeRADIUS valid. They are described with each option.
  - As the web GUI does, a change regenerates the users file of FreeRADIUS and restarts it.

notes:
  - When the XMLRPC sync of the package (Services > FreeRADIUS > XMLRPC Sync) is in V(auto) mode, a change reaches the High
    Availability peer with the next configuration sync, which saving the page in the web GUI starts, but the module does not.
    On an HA pair, start a sync after the changes, for example with M(pfsensible.core.pfsense_rewrite_config).
  - In V(manual) mode, the sync of the package runs with each change, to the hosts of the XMLRPC sync page.
  - Because of a bug of the package (in version 0.16.4), the deletion of the last user never reaches the peer or the hosts
    of the sync, in either mode. They receive an empty list of users and keep theirs. Delete that user on them too.
  - The diff and the commands show a placeholder instead of the password, the OTP secret and the PIN.

options:
  username:
    description:
      - Name of the user. The module also refuses a double quote or a line break, which would break the users file of FreeRADIUS.
      - With O(otp=true), letters, digits, C(_), C(.) and C(-) only.
    type: str
    required: true
  password:
    description:
      - Password of the user, or its hash with the hashed values of O(password_encryption). It must not contain a double quote or a
        line break.
      - Must be empty with O(otp=true).
      - Empty for a new user when omitted. When omitted, the stored password is kept.
    type: str
  password_encryption:
    description:
      - How O(password) is stored in the users file. V(MD5-Password) hashes it. V(MD5-Password-hashed) and V(NT-Password-hashed)
        take a password that is already hashed.
      - V(Cleartext-Password) for a new user when omitted.
    type: str
    choices: [Cleartext-Password, MD5-Password, MD5-Password-hashed, NT-Password-hashed]
  otp:
    description:
      - Authenticate the user with a one-time password instead of O(password).
      - When O(otp=false), the module empties the OTP secret, the PIN and the time offset, as the web GUI does.
      - V(false) for a new user when omitted.
    type: bool
  otp_method:
    description:
      - OTP method. V(motp) for Mobile-OTP, V(googleauth) for Google Authenticator (TOTP).
      - V(motp) for a new user when omitted.
    type: str
    choices: [motp, googleauth]
  otp_secret:
    description:
      - Init-Secret of the OTP, at least 16 characters.
      - With V(motp), C(0-9) and C(a-f) only.
      - With V(googleauth), base32, C(A-Z) and C(2-7) only, and a multiple of 8 characters long. The package script decodes it
        with Python's C(base64.b32decode()), which fails on anything else, so every login would fail. The web GUI also accepts
        lowercase letters and other digits.
      - Required with O(otp=true). When omitted, the stored secret is kept.
    type: str
  otp_pin:
    description:
      - PIN of the OTP, 4 to 8 digits. With V(googleauth), the user types it before the code of the authenticator.
      - Required with O(otp=true). When omitted, the stored PIN is kept.
    type: str
  otp_offset:
    description:
      - Time offset of the OTP client, for a client in another time zone. V(0), or a multiple of 15 of 2 to 4 digits, with an
        optional minus sign.
      - V(0) for a new user with O(otp=true) when omitted.
    type: int
  redirection_url:
    description: URL to redirect the user to after a successful login (WISPr-Redirection-URL).
    type: str
  simultaneous_use:
    description: Maximum number of simultaneous connections of the user, an integer. An empty string means no limit.
    type: str
  description:
    description: Description of the user. Letters, digits, spaces and C(_,.;:+=()-) only.
    type: str
  framed_ip_address:
    description: IPv4 address to give to the user (Framed-IP-Address).
    type: str
  framed_ip_netmask:
    description: Subnet mask of O(framed_ip_address) (Framed-IP-Netmask), for example V(255.255.255.0). Needs O(framed_ip_address).
    type: str
  framed_route:
    description:
      - IPv4 route to give to the user (Framed-Route), as C(subnet gateway metric...), separated by single spaces.
      - For example V(192.0.2.0/24 192.0.2.1 1).
    type: str
  framed_ipv6_address:
    description:
      - IPv6 address (Framed-IPv6-Address) or, with a prefix length, IPv6 prefix (Framed-IPv6-Prefix) to give to the user.
    type: str
  framed_ipv6_route:
    description:
      - IPv6 route to give to the user (Framed-IPv6-Route), as C(prefix gateway metric...), separated by single spaces.
      - For example V(2001:db8:1::/64 2001:db8::1 1).
    type: str
  vlan_id:
    description: VLAN ID or name to put the user in (Tunnel-Private-Group-ID). It must not contain a double quote or a line break.
    type: str
  expiration:
    description: Date when the account expires, as C(Mmm dd yyyy), for example V(Jan 01 2027).
    type: str
  session_timeout:
    description: Time until the user must log in again, in seconds, an integer.
    type: str
  login_time:
    description:
      - When the user may log in (Login-Time), for example V(Wk0855-2305,Sa,Su2230-0230). Empty means always.
      - Letters, digits, C(,), C(|) and C(-) only.
    type: str
  amount_of_time:
    description: Time the user may stay logged in during O(amount_of_time_period), in minutes, an integer.
    type: str
  amount_of_time_period:
    description:
      - Period after which O(amount_of_time) starts again.
      - V(daily) for a new user when omitted.
    type: str
    choices: [daily, weekly, monthly, forever]
  amount_of_traffic:
    description: Download and upload traffic allowed to the user during O(amount_of_traffic_period), in megabytes, an integer.
    type: str
  amount_of_traffic_period:
    description:
      - Period of O(amount_of_traffic). The package does not reset the counter itself.
      - V(daily) for a new user when omitted.
    type: str
    choices: [daily, weekly, monthly, forever]
  max_bandwidth_down:
    description: Maximum download bandwidth of the user, in kilobits per second, an integer from 0 to 4294967.
    type: str
  max_bandwidth_up:
    description: Maximum upload bandwidth of the user, in kilobits per second, an integer from 0 to 4294967.
    type: str
  acct_interim_interval:
    description: Time between the interim accounting updates, in seconds, an integer greater than 60.
    type: str
  top_attributes:
    description:
      - Additional RADIUS attributes written above the entry of the user, one line per item.
      - The package stores them separated by C(|), so an item must not contain C(|) or a line break.
    type: list
    elements: str
  check_attributes:
    description: Additional RADIUS check items of the user, one per item. Same characters as O(top_attributes).
    type: list
    elements: str
  reply_attributes:
    description: Additional RADIUS reply items of the user, one per item. Same characters as O(top_attributes).
    type: list
    elements: str
  state:
    description: State in which to leave the user.
    type: str
    choices: [present, absent]
    default: present

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: A user with Google Authenticator
  pfsensible.freeradius.pfsense_freeradius_user:
    username: jdoe
    otp: true
    otp_method: googleauth
    otp_secret: "{{ vault_jdoe_otp_secret }}"
    otp_pin: "{{ vault_jdoe_otp_pin }}"
    description: Jane Doe

- name: A user with a password, in a VLAN
  pfsensible.freeradius.pfsense_freeradius_user:
    username: printer
    password: "{{ vault_printer_password }}"
    vlan_id: "30"
    session_timeout: "3600"

- name: Remove a user
  pfsensible.freeradius.pfsense_freeradius_user:
    username: jdoe
    state: absent
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update freeradius_user 'jdoe' set otp_secret='VALUE_SPECIFIED_IN_NO_LOG_PARAMETER', description='Jane Doe'"]
"""

import datetime
import re
from urllib.parse import urlparse

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

PERIODS = ["daily", "weekly", "monthly", "forever"]

FREERADIUS_USER_ARGUMENT_SPEC = dict(
    username=dict(type="str", required=True),
    password=dict(type="str", no_log=True),
    password_encryption=dict(type="str", choices=["Cleartext-Password", "MD5-Password", "MD5-Password-hashed", "NT-Password-hashed"], no_log=False),
    otp=dict(type="bool"),
    otp_method=dict(type="str", choices=["motp", "googleauth"]),
    otp_secret=dict(type="str", no_log=True),
    otp_pin=dict(type="str", no_log=True),
    otp_offset=dict(type="int"),
    redirection_url=dict(type="str"),
    simultaneous_use=dict(type="str"),
    description=dict(type="str"),
    framed_ip_address=dict(type="str"),
    framed_ip_netmask=dict(type="str"),
    framed_route=dict(type="str"),
    framed_ipv6_address=dict(type="str"),
    framed_ipv6_route=dict(type="str"),
    vlan_id=dict(type="str"),
    expiration=dict(type="str"),
    session_timeout=dict(type="str"),
    login_time=dict(type="str"),
    amount_of_time=dict(type="str"),
    amount_of_time_period=dict(type="str", choices=PERIODS),
    amount_of_traffic=dict(type="str"),
    amount_of_traffic_period=dict(type="str", choices=PERIODS),
    max_bandwidth_down=dict(type="str"),
    max_bandwidth_up=dict(type="str"),
    acct_interim_interval=dict(type="str"),
    top_attributes=dict(type="list", elements="str"),
    check_attributes=dict(type="list", elements="str"),
    reply_attributes=dict(type="list", elements="str"),
    state=dict(type="str", choices=["present", "absent"], default="present"),
)

# The fields of a user, by option
FIELDS = dict(
    username="varusersusername",
    password="varuserspassword",
    password_encryption="varuserspasswordencryption",
    otp="varusersmotpenable",
    otp_method="varusersauthmethod",
    otp_secret="varusersmotpinitsecret",
    otp_pin="varusersmotppin",
    otp_offset="varusersmotpoffset",
    redirection_url="varuserswisprredirectionurl",
    simultaneous_use="varuserssimultaneousconnect",
    description="description",
    framed_ip_address="varusersframedipaddress",
    framed_ip_netmask="varusersframedipnetmask",
    framed_route="varusersframedroute",
    framed_ipv6_address="varusersframedip6address",
    framed_ipv6_route="varusersframedip6route",
    vlan_id="varusersvlanid",
    expiration="varusersexpiration",
    session_timeout="varuserssessiontimeout",
    login_time="varuserslogintime",
    amount_of_time="varusersamountoftime",
    amount_of_time_period="varuserspointoftime",
    amount_of_traffic="varusersmaxtotaloctets",
    amount_of_traffic_period="varusersmaxtotaloctetstimerange",
    max_bandwidth_down="varusersmaxbandwidthdown",
    max_bandwidth_up="varusersmaxbandwidthup",
    acct_interim_interval="varusersacctinteriminterval",
    top_attributes="varuserstopadditionaloptions",
    check_attributes="varuserscheckitemsadditionaloptions",
    reply_attributes="varusersreplyitemsadditionaloptions",
)
# Every field the web GUI stores for a new user, in its order, with its default
NEW_USER = [
    ("sortable", ""),
    ("varusersusername", ""),
    ("varuserspassword", ""),
    ("varuserspasswordencryption", "Cleartext-Password"),
    ("varusersmotpenable", ""),
    ("varusersauthmethod", "motp"),
    ("varusersmotpinitsecret", ""),
    ("varusersmotppin", ""),
    # 0 when the OTP is enabled: the web GUI disables the input otherwise, and stores it empty
    ("varusersmotpoffset", ""),
    ("qrcodetext", ""),
    ("varuserswisprredirectionurl", ""),
    ("varuserssimultaneousconnect", ""),
    ("description", ""),
    ("varusersframedipaddress", ""),
    ("varusersframedipnetmask", ""),
    ("varusersframedroute", ""),
    ("varusersframedip6address", ""),
    ("varusersframedip6route", ""),
    ("varusersvlanid", ""),
    ("varusersexpiration", ""),
    ("varuserssessiontimeout", ""),
    ("varuserslogintime", ""),
    ("varusersamountoftime", ""),
    # The web GUI stores this period capitalized, as FreeRADIUS needs it in Max-Daily-Session and the like
    ("varuserspointoftime", "Daily"),
    ("varusersmaxtotaloctets", ""),
    ("varusersmaxtotaloctetstimerange", "daily"),
    ("varusersmaxbandwidthdown", ""),
    ("varusersmaxbandwidthup", ""),
    ("varusersacctinteriminterval", ""),
    ("varuserstopadditionaloptions", ""),
    ("varuserscheckitemsadditionaloptions", ""),
    ("varusersreplyitemsadditionaloptions", ""),
]
SECRET_FIELDS = ("varuserspassword", "varusersmotpinitsecret", "varusersmotppin")
# The OTP inputs that the web GUI disables, and so stores empty, when the OTP is not enabled
OTP_FIELDS = ("varusersmotpinitsecret", "varusersmotppin", "varusersmotpoffset")
LIST_OPTIONS = ("top_attributes", "check_attributes", "reply_attributes")
INTEGER_OPTIONS = ("simultaneous_use", "session_timeout", "amount_of_time", "amount_of_traffic")
BANDWIDTH_OPTIONS = ("max_bandwidth_down", "max_bandwidth_up")
BANDWIDTH_MAX = 4294967

# freeradius_validate_users() of the package. The web GUI trims its inputs, so the expressions end with \Z, which a
# trailing line break does not match, rather than $
OTP_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]*\Z")
MOTP_SECRET_RE = re.compile(r"^[0-9a-f]{16,}\Z")
# Base32 without padding, as googleauth.py decodes it
GOOGLEAUTH_SECRET_RE = re.compile(r"^(?:[A-Z2-7]{8}){2,}\Z")
PIN_RE = re.compile(r"^[0-9]{4,8}\Z")
OFFSET_RE = re.compile(r"^-?[0-9]{2,4}\Z")
DESCRIPTION_RE = re.compile(r"^[a-zA-Z0-9 _,.;:+=()-]*\Z")
LOGIN_TIME_RE = re.compile(r"^[a-zA-Z0-9,|-]*\Z")
INTEGER_RE = re.compile(r"^[0-9]+\Z")
IPV4_SUBNET_RE = re.compile(r"^([0-9.]{7,15})/([0-9]{1,3})\Z")
IPV6_SUBNET_RE = re.compile(r"^([0-9a-fA-F:.]{2,45})/([0-9]{1,3})\Z")
URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*\Z")
# The package writes these between double quotes in the users file
QUOTED_RE = re.compile(r"[\"\r\n]")

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"

# What the package runs when a user is saved
FREERADIUS_USER_SAVE_PHP_COMMAND = """
require_once("/usr/local/pkg/freeradius.inc");
freeradius_settings_resync(false);
freeradius_users_resync();
"""
# What the package runs when a user is deleted
FREERADIUS_USER_DELETE_PHP_COMMAND = """
require_once("/usr/local/pkg/freeradius.inc");
freeradius_users_resync();
"""


class PFSenseFreeRADIUSUserModule(PFSenseModuleBase):
    """ module managing the users of the FreeRADIUS package """

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """ return argument spec """
        return FREERADIUS_USER_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseFreeRADIUSUserModule, self).__init__(
            module, pfsense, package="freeradius3", name="pfsense_freeradius_user", root="freeradius", node="config", create_root=True,
        )
        self.entry = None
        self.given = dict()
        self.final = dict()

    ##############################
    # params processing
    #
    def _find_entry(self):
        """ the user with the name of the task """
        found = [elt for elt in self.elements if elt.findtext("varusersusername") == self.params["username"]]
        # The web GUI does not check that a user name is unique
        if len(found) > 1:
            self.module.fail_json(msg="Found multiple users for {0}.".format(self._get_obj_name()))
        return found[0] if found else None

    def _given_fields(self):
        """ the fields of the options given to the task, as the web GUI stores them """
        given = dict()
        for option, field in FIELDS.items():
            value = self.params.get(option)
            if value is None:
                continue
            if option == "otp":
                value = "on" if value else ""
            elif option == "amount_of_time_period":
                value = value.capitalize()
            elif option in LIST_OPTIONS:
                value = "|".join(value)
            given[field] = str(value)
        return given

    def _validate_params(self):
        """ do the checks of the web GUI """
        params = self.params
        self.entry = self._find_entry()
        if params["state"] == "absent":
            return

        self._validate_options()

        self.given = self._given_fields()
        if self.entry is not None:
            self.final = self.pfsense.element_to_dict(self.entry)
        else:
            self.final = dict(NEW_USER)
            if self.given.get("varusersmotpenable") == "on":
                self.final["varusersmotpoffset"] = "0"
        self.final.update(self.given)
        if params.get("otp") is False:
            for field in OTP_FIELDS:
                self.final[field] = ""
        self._validate_final()

    def _validate_options(self):
        """ check the options given to the task """
        params = self.params
        fail = self.module.fail_json

        if not params["username"]:
            fail(msg="username must not be empty")
        for option in ("username", "password", "vlan_id"):
            if params.get(option) is not None and QUOTED_RE.search(params[option]):
                fail(msg="{0} must not contain a double quote or a line break".format(option))

        offset = params.get("otp_offset")
        if offset is not None and offset != 0 and (not OFFSET_RE.match(str(offset)) or offset % 15 != 0):
            fail(msg="otp_offset must be 0 or a multiple of 15 of 2 to 4 digits")

        if params.get("redirection_url"):
            url = urlparse(params["redirection_url"])
            if not URL_SCHEME_RE.match(url.scheme) or not url.netloc or re.search(r"\s", params["redirection_url"]):
                fail(msg="redirection_url must be a valid URL")
        for option in INTEGER_OPTIONS:
            if params.get(option) and not INTEGER_RE.match(params[option]):
                fail(msg="{0} must be an integer".format(option))
        for option in BANDWIDTH_OPTIONS:
            if params.get(option) and (not INTEGER_RE.match(params[option]) or int(params[option]) > BANDWIDTH_MAX):
                fail(msg="{0} must be an integer from 0 to {1}".format(option, BANDWIDTH_MAX))
        if params.get("acct_interim_interval") and (not INTEGER_RE.match(params["acct_interim_interval"]) or int(params["acct_interim_interval"]) <= 60):
            fail(msg="acct_interim_interval must be an integer greater than 60")
        if params.get("description") and not DESCRIPTION_RE.match(params["description"]):
            fail(msg="description may only contain letters, digits, spaces and _,.;:+=()-")
        if params.get("login_time") and not LOGIN_TIME_RE.match(params["login_time"]):
            fail(msg="login_time may only contain letters, digits, ',', '|' and '-'")

        if params.get("framed_ip_address") and not self.pfsense.is_ipv4_address(params["framed_ip_address"]):
            fail(msg="framed_ip_address must be an IPv4 address")
        if params.get("framed_ip_netmask") and not self._is_netmask(params["framed_ip_netmask"]):
            fail(msg="framed_ip_netmask must be a valid subnet mask")
        if params.get("framed_route"):
            self._validate_route("framed_route", params["framed_route"], self.pfsense.is_ipv4_address, self._is_ipv4_subnet)
        if params.get("framed_ipv6_address"):
            if not self.pfsense.is_ipv6_address(params["framed_ipv6_address"]) and not self._is_ipv6_subnet(params["framed_ipv6_address"]):
                fail(msg="framed_ipv6_address must be an IPv6 address or prefix")
        if params.get("framed_ipv6_route"):
            self._validate_route("framed_ipv6_route", params["framed_ipv6_route"], self.pfsense.is_ipv6_address, self._is_ipv6_subnet)

        if params.get("expiration"):
            try:
                year = datetime.datetime.strptime(params["expiration"], "%b %d %Y").year
            except ValueError:
                year = None
            if year is None:
                fail(msg="expiration must be a date such as 'Jan 01 2027'")
            elif year < 1970:
                fail(msg="expiration must be in 1970 or later")

        for option in LIST_OPTIONS:
            for item in params.get(option) or []:
                if "|" in item or "\n" in item or "\r" in item:
                    fail(msg="{0} must not contain '|' or line breaks".format(option))

    def _validate_final(self):
        """ check the user as it will be stored, as the web GUI checks what it posts """
        params = self.params
        final = self.final
        fail = self.module.fail_json

        if final.get("varusersmotpenable") == "on":
            if not OTP_USERNAME_RE.match(params["username"]):
                fail(msg="username may only contain letters, digits, _, . and - when otp is true")
            if final.get("varuserspassword"):
                fail(msg="password must be empty when otp is true")
            if not final.get("varusersmotpinitsecret"):
                fail(msg="otp_secret is required when otp is true")
            if not final.get("varusersmotppin"):
                fail(msg="otp_pin is required when otp is true")
            # The stored secret and PIN are checked when the OTP settings change
            if any(params.get(option) is not None for option in ("otp", "otp_method", "otp_secret")):
                stored = "" if params.get("otp_secret") is not None else "the stored "
                if final.get("varusersauthmethod") == "googleauth":
                    if not GOOGLEAUTH_SECRET_RE.match(final["varusersmotpinitsecret"]):
                        fail(msg="{0}otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth".format(stored))
                elif not MOTP_SECRET_RE.match(final["varusersmotpinitsecret"]):
                    fail(msg="{0}otp_secret must have at least 16 characters, 0-9 and a-f only, for motp".format(stored))
            if any(params.get(option) is not None for option in ("otp", "otp_pin")) and not PIN_RE.match(final["varusersmotppin"]):
                fail(msg="{0}otp_pin must have 4 to 8 digits".format("" if params.get("otp_pin") is not None else "the stored "))
        elif params.get("otp_secret") or params.get("otp_pin") or params.get("otp_offset"):
            fail(msg="otp_secret, otp_pin and otp_offset need otp to be true")

        if final.get("varusersframedipnetmask") and not final.get("varusersframedipaddress"):
            fail(msg="framed_ip_netmask needs framed_ip_address")

    @staticmethod
    def _is_netmask(mask):
        """ a valid IPv4 subnet mask, as freeradius_validate_users() computes it """
        parts = mask.split(".")
        if len(parts) != 4 or not all(INTEGER_RE.match(part) and int(part) <= 255 for part in parts):
            return False
        value = 0
        for part in parts:
            value = value * 256 + int(part)
        inverted = value ^ 0xFFFFFFFF
        # The ones of a mask are contiguous: its inverse plus one is a power of two
        return inverted & (inverted + 1) == 0

    def _is_ipv4_subnet(self, value):
        """ is_subnetv4() of pfSense """
        match = IPV4_SUBNET_RE.match(value)
        return bool(match) and self.pfsense.is_ipv4_address(match.group(1)) and int(match.group(2)) <= 32

    def _is_ipv6_subnet(self, value):
        """ is_subnetv6() of pfSense """
        match = IPV6_SUBNET_RE.match(value)
        return bool(match) and self.pfsense.is_ipv6_address(match.group(1)) and int(match.group(2)) <= 128

    def _validate_route(self, option, value, is_address, is_subnet):
        """ a route as 'subnet gateway metric...', as freeradius_validate_users() checks it """
        parts = value.split(" ")
        if len(parts) < 3 or not (is_address(parts[0]) or is_subnet(parts[0])) or not is_address(parts[1]) \
                or not all(INTEGER_RE.match(metric) for metric in parts[2:]):
            self.module.fail_json(msg="{0} must be 'subnet gateway metric...', separated by single spaces".format(option))

    def _params_to_obj(self):
        """ return a dict from module params """
        obj = dict(varusersusername=self.params["username"])
        if self.params["state"] == "present":
            self.target_elt = self.entry
            if self.target_elt is None:
                # A new user gets every field, in the order of the web GUI
                return dict((field, self.final[field]) for field, dummy in NEW_USER)
            obj.update(self.given)
            if self.params.get("otp") is False:
                for field in OTP_FIELDS:
                    obj[field] = ""
        return obj

    ##############################
    # XML processing
    #
    def _find_target(self):
        """ find the XML target_elt """
        return self.entry

    ##############################
    # run
    #
    def _update(self):
        """ apply the change as the web GUI does, which runs less when a user is deleted """
        if self.params["state"] == "absent":
            return self.pfsense.phpshell(FREERADIUS_USER_DELETE_PHP_COMMAND)
        return self.pfsense.phpshell(FREERADIUS_USER_SAVE_PHP_COMMAND)

    def _run_post(self):
        # The diff holds the stored user. Ansible only hides the secrets given to this task: hide the stored ones too, and
        # give a previous secret another placeholder so that the diff still shows a change
        before, after = dict(self.diff["before"]), dict(self.diff["after"])
        for field in SECRET_FIELDS:
            if before.get(field):
                before[field] = REDACTED_PREVIOUS if after.get(field) and after[field] != before[field] else REDACTED
            if after.get(field):
                after[field] = REDACTED
        self.diff["before"], self.diff["after"] = before, after

    ##############################
    # Logging
    #
    def _get_obj_name(self):
        """ return obj's name """
        return "'{0}'".format(self.params["username"])

    @staticmethod
    def _view(values, other=None):
        """ the options of a user's fields, as the task gives them, with placeholders for the secrets """
        view = dict()
        for option, field in FIELDS.items():
            if option == "username" or values.get(field) is None:
                continue
            value = values[field]
            if field in SECRET_FIELDS and value:
                # A previous secret gets another placeholder, so that a change shows
                value = REDACTED_PREVIOUS if other is not None and other.get(field) and other[field] != value else REDACTED
            elif option == "otp":
                value = value == "on"
            elif option == "amount_of_time_period":
                value = value.lower()
            view[option] = value
        return view

    def _log_fields(self, before=None):
        """ generate pseudo-CLI command fields parameters """
        values = ""
        if before is None:
            after = self._view(self.obj)
            for option in FIELDS:
                if after.get(option) != "":
                    values += self.format_cli_field(after, option, fvalue=self.fvalue_bool if option == "otp" else None)
            return values
        after = self._view(self.diff["after"])
        before = self._view(before, other=self.diff["after"])
        for option in FIELDS:
            fvalue = self.fvalue_bool if option == "otp" else None
            values += self.format_updated_cli_field(after, before, option, fvalue=fvalue, add_comma=(values), log_none=False)
        return values


def main():
    module = AnsibleModule(
        argument_spec=FREERADIUS_USER_ARGUMENT_SPEC,
        supports_check_mode=True)

    pfmodule = PFSenseFreeRADIUSUserModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
