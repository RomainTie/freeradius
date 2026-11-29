#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_freeradius_client

short_description: Manage the NAS clients of FreeRADIUS

version_added: "0.1.0"

description:
  - Manage the entries of Services > FreeRADIUS > NAS / Clients, the RADIUS clients (NAS) that FreeRADIUS accepts requests from.
  - A client is found by its O(shortname). The module fails when more than one client has it, which the web GUI allows.
  - The freeradius3 package must be installed.
  - Omitted options preserve the settings of an existing client, its shared secret included. A new client gets the defaults of the web GUI.
  - The module refuses to delete the last client. With no client, the package writes a built-in client for 127.0.0.1 with the
    shared secret C(pfsense).
  - As the web GUI does, a change regenerates the clients of FreeRADIUS and restarts it.

notes:
  - When the XMLRPC sync of the package (Services > FreeRADIUS > XMLRPC Sync) is in V(auto) mode, a change reaches the High
    Availability peer with the next configuration sync, which saving the page in the web GUI starts, but the module does not.
    On an HA pair, start a sync after the changes, for example with M(pfsensible.core.pfsense_rewrite_config).
  - The diff and the commands show a placeholder instead of the shared secret and the NAS password.

options:
  shortname:
    description:
      - Short name of the client, which names it in the configuration of FreeRADIUS. Generally the hostname of the NAS.
      - Letters, digits, C(_), C(.) and C(-) only.
    type: str
    required: true
  address:
    description:
      - IP address of the client, a network in CIDR notation, or V(*) for any address of O(ipversion).
      - Required to create a client.
    type: str
  ipversion:
    description:
      - IP version of O(address).
      - V(ipv4) for a new client when omitted.
    type: str
    choices: [ipv4, ipv6]
  secret:
    description:
      - Shared secret of the client. At most 31 bytes, the limit of FreeRADIUS, which the web GUI checks.
      - It must not contain a single quote or a backslash. The package writes the secret between single quotes, where a backslash
        escapes the next character. The web GUI asks to escape both. The module refuses them, so that the stored secret is the
        one FreeRADIUS uses. It also refuses a line break, which would break the configuration of FreeRADIUS.
      - Required to create a client. When omitted, the stored secret is kept.
    type: str
  proto:
    description:
      - Protocol the client uses.
      - V(udp) for a new client when omitted.
    type: str
    choices: [udp, tcp]
  nastype:
    description:
      - NAS type of the client, which C(checkrad) uses for the simultaneous use checks.
      - V(other) for a new client when omitted.
    type: str
    choices: [cisco, cvx, computone, digitro, livingston, juniper, max40xx, mikrotik, mikrotik_snmp, multitech, netserver, pathras,
              pr3000, pr4000, patton, portslave, redback, tc, usrhiper, versanet, dot1x, other]
  require_message_authenticator:
    description:
      - Require the Message-Authenticator attribute in the Access-Request packets of the client (RFC 5080).
      - V(false) for a new client when omitted.
    type: bool
  max_connections:
    description:
      - Maximum number of simultaneous TCP connections from the client, used only with O(proto=tcp). V(0) means no limit.
      - V(16) for a new client when omitted.
    type: int
  nas_login:
    description:
      - Login on the NAS, for simultaneous use checks with SNMP or finger instead of the C(radutmp) file.
      - The package writes it without quotes, so it must not contain whitespace, quotes or backslashes.
      - Empty for a new client when omitted.
    type: str
  nas_password:
    description:
      - Password of O(nas_login) on the NAS. Same characters as O(nas_login).
      - Empty for a new client when omitted. When omitted, the stored password is kept.
    type: str
  description:
    description: Description of the client. Letters, digits, spaces and C(_,.;:+=()-) only.
    type: str
  state:
    description: State in which to leave the client.
    type: str
    choices: [present, absent]
    default: present

author: Romain Tiennot (@RomainTie)
"""

EXAMPLES = r"""
- name: Accept the local RADIUS requests of pfSense
  pfsensible.freeradius.pfsense_freeradius_client:
    shortname: pfsenselocal
    address: 127.0.0.1
    secret: "{{ vault_radius_secret }}"
    require_message_authenticator: true
    description: pfSense webGUI and OpenVPN

- name: Accept the access points of a network
  pfsensible.freeradius.pfsense_freeradius_client:
    shortname: wifi-aps
    address: 192.0.2.0/24
    secret: "{{ vault_wifi_secret }}"

- name: Remove a client
  pfsensible.freeradius.pfsense_freeradius_client:
    shortname: wifi-aps
    state: absent
"""

RETURN = r"""
commands:
    description: Pseudo-CLI commands describing configuration changes.
    returned: always
    type: list
    elements: str
    sample: ["update freeradius_client 'pfsenselocal' set secret='VALUE_SPECIFIED_IN_NO_LOG_PARAMETER', require_message_authenticator=True"]
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

NASTYPES = ["cisco", "cvx", "computone", "digitro", "livingston", "juniper", "max40xx", "mikrotik", "mikrotik_snmp", "multitech", "netserver",
            "pathras", "pr3000", "pr4000", "patton", "portslave", "redback", "tc", "usrhiper", "versanet", "dot1x", "other"]

FREERADIUS_CLIENT_ARGUMENT_SPEC = dict(
    shortname=dict(type="str", required=True),
    address=dict(type="str"),
    ipversion=dict(type="str", choices=["ipv4", "ipv6"]),
    secret=dict(type="str", no_log=True),
    proto=dict(type="str", choices=["udp", "tcp"]),
    nastype=dict(type="str", choices=NASTYPES),
    require_message_authenticator=dict(type="bool"),
    max_connections=dict(type="int"),
    nas_login=dict(type="str"),
    nas_password=dict(type="str", no_log=True),
    description=dict(type="str"),
    state=dict(type="str", choices=["present", "absent"], default="present"),
)

# The fields of a client, by option, in the order of the web GUI
FIELDS = dict(
    address="varclientip",
    ipversion="varclientipversion",
    shortname="varclientshortname",
    secret="varclientsharedsecret",
    proto="varclientproto",
    nastype="varclientnastype",
    require_message_authenticator="varrequiremessageauthenticator",
    max_connections="varclientmaxconnections",
    nas_login="varclientlogininput",
    nas_password="varclientpasswordinput",
    description="description",
)
SECRET_FIELDS = ("varclientsharedsecret", "varclientpasswordinput")
# The values of the web GUI for ipversion
IPVERSIONS = dict(ipv4="ipaddr", ipv6="ipv6addr")
# The defaults of the web GUI for a new client
DEFAULTS = dict(
    varclientipversion="ipaddr",
    varclientproto="udp",
    varclientnastype="other",
    varrequiremessageauthenticator="no",
    varclientmaxconnections="16",
    varclientlogininput="",
    varclientpasswordinput="",
    description="",
)
# freeradius_validate_clients() of the package. The web GUI trims its inputs, so the expressions end with \Z, which a
# trailing line break does not match, rather than $
SHORTNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+\Z")
DESCRIPTION_RE = re.compile(r"^[a-zA-Z0-9 _,.;:+=()-]*\Z")
ADDRESS_PREFIX_RE = re.compile(r"^(.+)/(\d+)\Z")
# FreeRADIUS limits the shared secret to 31 characters, which the web GUI counts in bytes
SECRET_MAX_LENGTH = 31
# The package writes the NAS login and password without quotes
UNQUOTED_RE = re.compile(r"""^[^\s'"\\]*\Z""")

REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
REDACTED_PREVIOUS = "(previous value)"

# What the package runs when a client is saved or deleted
FREERADIUS_CLIENT_PHP_COMMAND = """
require_once("/usr/local/pkg/freeradius.inc");
freeradius_clients_resync();
"""


class PFSenseFreeRADIUSClientModule(PFSenseModuleBase):
    """ module managing the NAS clients of the FreeRADIUS package """

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """ return argument spec """
        return FREERADIUS_CLIENT_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSenseFreeRADIUSClientModule, self).__init__(
            module, pfsense, package="freeradius3", name="pfsense_freeradius_client", root="freeradiusclients", node="config",
            create_root=True, update_php=FREERADIUS_CLIENT_PHP_COMMAND,
        )

    ##############################
    # params processing
    #
    def _find_entry(self):
        """ the client with the short name of the task """
        found = [elt for elt in self.elements if elt.findtext("varclientshortname") == self.params["shortname"]]
        # The web GUI does not check that a short name is unique
        if len(found) > 1:
            self.module.fail_json(msg="Found multiple clients for {0}.".format(self._get_obj_name()))
        return found[0] if found else None

    def _validate_params(self):
        """ do the checks of the web GUI """
        params = self.params
        entry = self._find_entry()
        if params["state"] == "absent":
            # With no client, freeradius_clients_resync() writes a built-in client with a well-known secret
            if entry is not None and len([elt for elt in self.elements if len(elt)]) == 1:
                self.module.fail_json(msg="{0} is the last client. With no client, the package writes a built-in client for 127.0.0.1 with "
                                          "the shared secret 'pfsense'. Add another client first.".format(self._get_obj_name()))
            return

        if not SHORTNAME_RE.match(params["shortname"]):
            self.module.fail_json(msg="shortname may only contain letters, digits, _, . and -")
        if entry is None:
            for option in ("address", "secret"):
                if not params.get(option):
                    self.module.fail_json(msg="{0} is required to create a client".format(option))

        if params.get("address") is not None or params.get("ipversion") is not None:
            address = params["address"] if params.get("address") is not None else entry.findtext("varclientip", "")
            ipversion = params.get("ipversion")
            if ipversion is None:
                stored = entry.findtext("varclientipversion") if entry is not None else None
                ipversion = "ipv6" if stored == "ipv6addr" else "ipv4"
            self._validate_address(address, ipversion)

        secret = params.get("secret")
        if secret is not None:
            if not secret:
                self.module.fail_json(msg="secret must not be empty")
            if len(secret.encode("utf-8")) > SECRET_MAX_LENGTH:
                self.module.fail_json(msg="secret must be at most {0} bytes long".format(SECRET_MAX_LENGTH))
            if re.search(r"['\\\r\n]", secret):
                self.module.fail_json(msg="secret must not contain a single quote, a backslash or a line break")
        if params.get("max_connections") is not None and params["max_connections"] < 0:
            self.module.fail_json(msg="max_connections must be 0 or more")
        for option in ("nas_login", "nas_password"):
            if params.get(option) is not None and not UNQUOTED_RE.match(params[option]):
                self.module.fail_json(msg="{0} must not contain whitespace, quotes or backslashes".format(option))
        if params.get("description") and not DESCRIPTION_RE.match(params["description"]):
            self.module.fail_json(msg="description may only contain letters, digits, spaces and _,.;:+=()-")

    def _validate_address(self, address, ipversion):
        """ the address checks of freeradius_validate_clients() """
        if address == "*":
            return
        match = ADDRESS_PREFIX_RE.match(address)
        if ipversion == "ipv4":
            if match:
                if not self.pfsense.is_ipv4_address(match.group(1)) or not 1 <= int(match.group(2)) <= 32:
                    self.module.fail_json(msg="address must be an IPv4 address or network, as ipversion is ipv4")
            elif not self.pfsense.is_ipv4_address(address):
                self.module.fail_json(msg="address must be an IPv4 address or network, as ipversion is ipv4")
        else:
            if match:
                if not self.pfsense.is_ipv6_address(match.group(1)) or not 1 <= int(match.group(2)) <= 128:
                    self.module.fail_json(msg="address must be an IPv6 address or network, as ipversion is ipv6")
            elif not self.pfsense.is_ipv6_address(address):
                self.module.fail_json(msg="address must be an IPv6 address or network, as ipversion is ipv6")

    def _params_to_obj(self):
        """ return a dict from module params """
        params = self.params
        values = dict(shortname=params["shortname"])
        if params["state"] == "present":
            for option in FIELDS:
                value = params.get(option)
                if value is None:
                    continue
                if option == "ipversion":
                    value = IPVERSIONS[value]
                elif option == "require_message_authenticator":
                    value = "yes" if value else "no"
                values[option] = str(value)

            self.target_elt = self._find_entry()
            if self.target_elt is None:
                # A new client gets every field, in the order of the web GUI
                obj = dict()
                for option, field in FIELDS.items():
                    obj[field] = values.get(option, DEFAULTS.get(field))
                return obj
        return dict((FIELDS[option], value) for option, value in values.items())

    ##############################
    # XML processing
    #
    def _find_target(self):
        """ find the XML target_elt """
        return self._find_entry()

    ##############################
    # run
    #
    def _run_post(self):
        # The diff holds the stored client. Ansible only hides the secrets given to this task: hide the stored ones too, and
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
        return "'{0}'".format(self.params["shortname"])

    @staticmethod
    def _view(values, other=None):
        """ the options of a client's fields, as the task gives them, with placeholders for the secrets """
        view = dict()
        for option, field in FIELDS.items():
            if option == "shortname" or values.get(field) is None:
                continue
            value = values[field]
            if field in SECRET_FIELDS and value:
                # A previous secret gets another placeholder, so that a change shows
                value = REDACTED_PREVIOUS if other is not None and other.get(field) and other[field] != value else REDACTED
            elif option == "ipversion":
                value = "ipv6" if value == "ipv6addr" else "ipv4"
            elif option == "require_message_authenticator":
                value = value == "yes"
            view[option] = value
        return view

    def _log_fields(self, before=None):
        """ generate pseudo-CLI command fields parameters """
        values = ""
        if before is None:
            after = self._view(self.obj)
            for option in FIELDS:
                if after.get(option) != "":
                    fvalue = self.fvalue_bool if option == "require_message_authenticator" else None
                    values += self.format_cli_field(after, option, fvalue=fvalue)
            return values
        after = self._view(self.diff["after"])
        before = self._view(before, other=self.diff["after"])
        for option in FIELDS:
            fvalue = self.fvalue_bool if option == "require_message_authenticator" else None
            values += self.format_updated_cli_field(after, before, option, fvalue=fvalue, add_comma=(values), log_none=False)
        return values


def main():
    module = AnsibleModule(
        argument_spec=FREERADIUS_CLIENT_ARGUMENT_SPEC,
        supports_check_mode=True)

    pfmodule = PFSenseFreeRADIUSClientModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
