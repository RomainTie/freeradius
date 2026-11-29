# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.freeradius.plugins.modules import pfsense_freeradius_client
# The test harness of pfsensible.core (its source tree: the built collection does not ship tests)
from ansible_collections.pfsensible.core.tests.unit.plugins.modules.pfsense_module import TestPFSenseModule


PACKAGE = "<package><name>freeradius3</name><internal_name>radiusd</internal_name></package>"
# A client as the web GUI stores it (fake secrets)
CLIENT = ("<config><varclientip>{0}</varclientip><varclientipversion>ipaddr</varclientipversion><varclientshortname>{1}</varclientshortname>"
          "<varclientsharedsecret>{2}</varclientsharedsecret><varclientproto>udp</varclientproto><varclientnastype>other</varclientnastype>"
          "<varrequiremessageauthenticator>no</varrequiremessageauthenticator><varclientmaxconnections>16</varclientmaxconnections>"
          "<varclientlogininput></varclientlogininput><varclientpasswordinput>{3}</varclientpasswordinput><description>{4}</description></config>")
LOCAL = CLIENT.format("127.0.0.1", "pfsenselocal", "fake-local-secret", "", "pfsenselocal")
SWITCH = CLIENT.format("192.0.2.10", "switch1", "fake-switch-secret", "fake-nas-password", "")
CLIENTS = "<freeradiusclients>{0}</freeradiusclients>"
RESYNC = "freeradius_clients_resync();"
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
PREVIOUS = "(previous value)"
STORED_SECRETS = ("fake-local-secret", "fake-switch-secret", "fake-nas-password")
FIELD_ORDER = ["varclientip", "varclientipversion", "varclientshortname", "varclientsharedsecret", "varclientproto", "varclientnastype",
               "varrequiremessageauthenticator", "varclientmaxconnections", "varclientlogininput", "varclientpasswordinput", "description"]


class TestPFSenseFreeRADIUSClientModule(TestPFSenseModule):
    module = pfsense_freeradius_client

    def setUp(self):
        super(TestPFSenseFreeRADIUSClientModule, self).setUp()
        self.write_config(PACKAGE + CLIENTS.format(LOCAL + SWITCH))

    def run_module(self, changed=False, **params):
        with set_module_args(params):
            return self.changed(changed)

    def fail_module(self, **params):
        with set_module_args(params):
            return self.failed()

    def write_config(self, packages):
        with open(self.tmp_file, "w") as config:
            config.write("<pfsense><version>24.0</version><installedpackages>{0}</installedpackages></pfsense>".format(packages))

    def entries(self):
        return [{child.tag: child.text or "" for child in entry} for entry in ET.parse(self.tmp_file).findall("installedpackages/freeradiusclients/config")]

    def assert_unchanged(self):
        self.assertEqual(len(self.entries()), 2)
        self.assertEqual(self.entries()[1]["varclientsharedsecret"], "fake-switch-secret")
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def assert_no_stored_secret(self, result):
        for secret in STORED_SECRETS:
            self.assertNotIn(secret, str(result))

    def test_secret_change_and_repeat(self):
        result = self.run_module(changed=True, shortname="pfsenselocal", secret="fake-new-secret", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_client 'pfsenselocal' set secret='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["varclientsharedsecret"], PREVIOUS)
        self.assertEqual(result["diff"]["after"]["varclientsharedsecret"], REDACTED)
        self.assertNotIn("fake-new-secret", str(result))
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[0]["varclientsharedsecret"], "fake-new-secret")
        self.assertEqual(self.entries()[1]["varclientsharedsecret"], "fake-switch-secret")
        self.assertIn(RESYNC, self.phpshell.call_args[0][0])
        self.assertEqual(self.run_module(shortname="pfsenselocal", secret="fake-new-secret")["commands"], [])

    def test_secret_kept_when_omitted(self):
        result = self.run_module(changed=True, shortname="switch1", description="Core switch", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_client 'switch1' set description='Core switch'"])
        # The secrets did not change: the same placeholder before and after
        self.assertEqual(result["diff"]["before"]["varclientsharedsecret"], REDACTED)
        self.assertEqual(result["diff"]["after"]["varclientsharedsecret"], REDACTED)
        self.assertEqual(result["diff"]["before"]["varclientpasswordinput"], REDACTED)
        self.assertEqual(result["diff"]["after"]["varclientpasswordinput"], REDACTED)
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[1]["varclientsharedsecret"], "fake-switch-secret")
        self.assertEqual(self.entries()[1]["varclientpasswordinput"], "fake-nas-password")

    def test_same_settings_no_change(self):
        result = self.run_module(shortname="pfsenselocal", address="127.0.0.1", ipversion="ipv4", secret="fake-local-secret", proto="udp",
                                 nastype="other", require_message_authenticator=False, max_connections=16, nas_login="", nas_password="",
                                 description="pfsenselocal")
        self.assertEqual(result["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_create_with_defaults(self):
        result = self.run_module(changed=True, shortname="aps", address="192.0.2.0/24", secret="fake-aps-secret", _ansible_diff=True)
        self.assertEqual(result["commands"], ["create freeradius_client 'aps', address='192.0.2.0/24', ipversion='ipv4', secret='{0}', proto='udp', "
                                              "nastype='other', require_message_authenticator=False, max_connections='16'".format(REDACTED)])
        self.assertEqual(result["diff"]["after"]["varclientsharedsecret"], REDACTED)
        self.assertNotIn("fake-aps-secret", str(result))
        # Every field of the web GUI, in its order, after the other clients
        entry = self.entries()[2]
        self.assertEqual(list(entry), FIELD_ORDER)
        self.assertEqual(entry, dict(varclientip="192.0.2.0/24", varclientipversion="ipaddr", varclientshortname="aps", varclientsharedsecret="fake-aps-secret",
                                     varclientproto="udp", varclientnastype="other", varrequiremessageauthenticator="no", varclientmaxconnections="16",
                                     varclientlogininput="", varclientpasswordinput="", description=""))
        self.assertIn(RESYNC, self.phpshell.call_args[0][0])

    def test_create_with_every_option(self):
        result = self.run_module(changed=True, shortname="nas6", address="2001:db8::/64", ipversion="ipv6", secret="fake-nas6-secret", proto="tcp",
                                 nastype="cisco", require_message_authenticator=True, max_connections=0, nas_login="!root",
                                 nas_password="fake-nas6-password", description="IPv6 NAS")
        self.assertEqual(result["commands"], ["create freeradius_client 'nas6', address='2001:db8::/64', ipversion='ipv6', secret='{0}', proto='tcp', "
                                              "nastype='cisco', require_message_authenticator=True, max_connections='0', nas_login='!root', "
                                              "nas_password='{0}', description='IPv6 NAS'".format(REDACTED)])
        self.assertNotIn("fake-nas6", str(result))
        self.assertEqual(self.entries()[2], dict(varclientip="2001:db8::/64", varclientipversion="ipv6addr", varclientshortname="nas6",
                                                 varclientsharedsecret="fake-nas6-secret", varclientproto="tcp", varclientnastype="cisco",
                                                 varrequiremessageauthenticator="yes", varclientmaxconnections="0", varclientlogininput="!root",
                                                 varclientpasswordinput="fake-nas6-password", description="IPv6 NAS"))

    @parameterized.expand([
        ("address", "192.0.2.0/28", "varclientip", "192.0.2.0/28", "address='192.0.2.0/28'"),
        ("address", "*", "varclientip", "*", "address='*'"),
        ("proto", "tcp", "varclientproto", "tcp", "proto='tcp'"),
        ("nastype", "dot1x", "varclientnastype", "dot1x", "nastype='dot1x'"),
        ("require_message_authenticator", True, "varrequiremessageauthenticator", "yes", "require_message_authenticator=True"),
        ("max_connections", 32, "varclientmaxconnections", "32", "max_connections='32'"),
        ("nas_login", "radius", "varclientlogininput", "radius", "nas_login='radius'"),
        ("nas_password", "fake-other-password", "varclientpasswordinput", "fake-other-password", "nas_password='{0}'".format(REDACTED)),
        ("nas_password", "", "varclientpasswordinput", "", "nas_password=''"),
    ])
    def test_update_option(self, option, value, field, stored, command):
        params = {"shortname": "switch1", option: value}
        result = self.run_module(changed=True, _ansible_diff=True, **params)
        self.assertEqual(result["commands"], ["update freeradius_client 'switch1' set {0}".format(command)])
        self.assertEqual(self.entries()[1][field], stored)
        self.assert_no_stored_secret(result)
        self.assertIn(RESYNC, self.phpshell.call_args[0][0])

    def test_clear_description(self):
        result = self.run_module(changed=True, shortname="pfsenselocal", description="")
        self.assertEqual(result["commands"], ["update freeradius_client 'pfsenselocal' set description=''"])
        self.assertEqual(self.entries()[0]["description"], "")

    def test_nas_password_change_shows_in_diff(self):
        result = self.run_module(changed=True, shortname="switch1", nas_password="fake-other-password", _ansible_diff=True)
        self.assertEqual(result["diff"]["before"]["varclientpasswordinput"], PREVIOUS)
        self.assertEqual(result["diff"]["after"]["varclientpasswordinput"], REDACTED)

    def test_ipversion_change(self):
        self.run_module(changed=True, shortname="switch1", address="2001:db8::10", ipversion="ipv6")
        self.assertEqual(self.entries()[1]["varclientip"], "2001:db8::10")
        self.assertEqual(self.entries()[1]["varclientipversion"], "ipv6addr")

    def test_address_checked_against_stored_ipversion(self):
        nas6 = CLIENT.format("2001:db8::10", "nas6", "fake-nas6-secret", "", "").replace(">ipaddr<", ">ipv6addr<")
        self.write_config(PACKAGE + CLIENTS.format(LOCAL + nas6))
        self.run_module(changed=True, shortname="nas6", address="2001:db8::11")
        self.assertEqual(self.entries()[1]["varclientip"], "2001:db8::11")
        self.assertIn("address must be an IPv6 address or network", self.fail_module(shortname="nas6", address="192.0.2.11")["msg"])

    def test_secret_of_31_characters(self):
        self.run_module(changed=True, shortname="switch1", secret="s" * 31)
        self.assertEqual(self.entries()[1]["varclientsharedsecret"], "s" * 31)

    def test_secret_of_31_bytes(self):
        self.run_module(changed=True, shortname="switch1", secret="s" + "é" * 15)
        self.assertEqual(self.entries()[1]["varclientsharedsecret"], "s" + "é" * 15)

    def test_delete_and_repeat(self):
        result = self.run_module(changed=True, shortname="switch1", state="absent", _ansible_diff=True)
        self.assertEqual(result["commands"], ["delete freeradius_client 'switch1'"])
        self.assertEqual(result["diff"]["before"]["varclientsharedsecret"], REDACTED)
        self.assertEqual(result["diff"]["before"]["varclientpasswordinput"], REDACTED)
        self.assert_no_stored_secret(result)
        self.assertEqual([entry["varclientshortname"] for entry in self.entries()], ["pfsenselocal"])
        self.assertIn(RESYNC, self.phpshell.call_args[0][0])
        self.assertEqual(self.run_module(shortname="switch1", state="absent")["commands"], [])

    def test_delete_last_client_refused(self):
        self.write_config(PACKAGE + CLIENTS.format(LOCAL))
        msg = self.fail_module(shortname="pfsenselocal", state="absent")["msg"]
        self.assertIn("'pfsenselocal' is the last client", msg)
        self.assertIn("shared secret 'pfsense'", msg)
        self.assertEqual(len(self.entries()), 1)
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_delete_last_client_with_empty_entry_refused(self):
        # pfSense drops an empty <config/> when it reads the configuration: it is not a client
        self.write_config(PACKAGE + CLIENTS.format("<config></config>" + LOCAL))
        self.assertIn("'pfsenselocal' is the last client", self.fail_module(shortname="pfsenselocal", state="absent")["msg"])
        self.phpshell.assert_not_called()

    def test_delete_missing_client_when_one_left(self):
        self.write_config(PACKAGE + CLIENTS.format(LOCAL))
        self.assertEqual(self.run_module(shortname="switch1", state="absent")["commands"], [])

    def test_check_mode(self):
        self.run_module(changed=True, shortname="switch1", secret="fake-new-secret", _ansible_check_mode=True)
        self.assert_unchanged()

    def test_create_root(self):
        # The package is installed but has no client yet
        self.write_config(PACKAGE)
        self.run_module(changed=True, shortname="pfsenselocal", address="127.0.0.1", secret="fake-local-secret")
        self.assertEqual([entry["varclientshortname"] for entry in self.entries()], ["pfsenselocal"])

    @parameterized.expand([
        ("shortname may only contain", dict(shortname="switch 1")),
        ("shortname may only contain", dict(shortname="")),
        ("address is required to create a client", dict(shortname="new", secret="fake-secret")),
        ("secret is required to create a client", dict(shortname="new", address="192.0.2.20")),
        ("secret must not be empty", dict(shortname="switch1", secret="")),
        ("secret must be at most 31 bytes long", dict(shortname="switch1", secret="s" * 32)),
        # The web GUI counts bytes: 16 characters of 2 bytes each
        ("secret must be at most 31 bytes long", dict(shortname="switch1", secret="é" * 16)),
        ("secret must not contain a single quote, a backslash or a line break", dict(shortname="switch1", secret="fake'secret")),
        ("secret must not contain a single quote, a backslash or a line break", dict(shortname="switch1", secret="fake\\secret")),
        # A secret encrypted from the output of echo ends with a line break
        ("secret must not contain a single quote, a backslash or a line break", dict(shortname="switch1", secret="fake-secret\n")),
        ("secret must not contain a single quote, a backslash or a line break", dict(shortname="switch1", secret="fake\rsecret")),
        # The web GUI trims its inputs: a trailing line break must not pass the checks
        ("shortname may only contain", dict(shortname="switch1\n", secret="fake-secret")),
        ("address must be an IPv4 address or network", dict(shortname="switch1", address="192.0.2.0/28\n")),
        ("nas_login must not contain whitespace, quotes or backslashes", dict(shortname="switch1", nas_login="radius\n")),
        ("description may only contain", dict(shortname="switch1", description="Core switch\n")),
        ("address must be an IPv4 address or network", dict(shortname="switch1", address="192.0.2.300")),
        ("address must be an IPv4 address or network", dict(shortname="switch1", address="192.0.2.0/0")),
        ("address must be an IPv4 address or network", dict(shortname="switch1", address="192.0.2.0/33")),
        ("address must be an IPv4 address or network", dict(shortname="switch1", address="2001:db8::1")),
        ("address must be an IPv6 address or network", dict(shortname="switch1", address="192.0.2.10", ipversion="ipv6")),
        ("address must be an IPv6 address or network", dict(shortname="switch1", address="2001:db8::/129", ipversion="ipv6")),
        # The stored address does not match the new IP version
        ("address must be an IPv6 address or network", dict(shortname="switch1", ipversion="ipv6")),
        ("max_connections must be 0 or more", dict(shortname="switch1", max_connections=-1)),
        ("nas_login must not contain whitespace, quotes or backslashes", dict(shortname="switch1", nas_login="ro user")),
        ("nas_password must not contain whitespace, quotes or backslashes", dict(shortname="switch1", nas_password='fake"password')),
        ("description may only contain", dict(shortname="switch1", description="Switch <core>")),
    ])
    def test_invalid_option(self, msg, params):
        self.assertIn(msg, self.fail_module(**params)["msg"])
        self.assert_unchanged()

    @parameterized.expand([
        ("update", dict(secret="fake-new-secret")),
        ("delete", dict(state="absent")),
    ])
    def test_duplicate_shortnames(self, name, params):
        # The web GUI accepts a second client with the same short name: the module must not pick one of them
        self.write_config(PACKAGE + CLIENTS.format(SWITCH + CLIENT.format("192.0.2.11", "switch1", "fake-other-secret", "", "")))
        self.assertEqual(self.fail_module(shortname="switch1", **params)["msg"], "Found multiple clients for 'switch1'.")
        self.assertEqual([entry["varclientsharedsecret"] for entry in self.entries()], ["fake-switch-secret", "fake-other-secret"])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_package_not_installed(self):
        self.write_config("")
        self.assertIn("Unable to find package freeradius3", self.fail_module(shortname="switch1", secret="fake-new-secret")["msg"])
