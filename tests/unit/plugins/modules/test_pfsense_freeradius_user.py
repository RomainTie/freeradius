# Copyright: (c) 2026, Romain Tiennot
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import (absolute_import, division, print_function)
__metaclass__ = type

import os
import xml.etree.ElementTree as ET

from parameterized import parameterized

from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import set_module_args
from ansible_collections.pfsensible.freeradius.plugins.modules import pfsense_freeradius_user
# The test harness of pfsensible.core (its source tree: the built collection does not ship tests)
from ansible_collections.pfsensible.core.tests.unit.plugins.modules.pfsense_module import TestPFSenseModule


PACKAGE = "<package><name>freeradius3</name><internal_name>radiusd</internal_name></package>"
# Every field of a user, in the order of the web GUI, with the values it stores for a new user
FIELD_ORDER = [
    "sortable", "varusersusername", "varuserspassword", "varuserspasswordencryption", "varusersmotpenable", "varusersauthmethod",
    "varusersmotpinitsecret", "varusersmotppin", "varusersmotpoffset", "qrcodetext", "varuserswisprredirectionurl", "varuserssimultaneousconnect",
    "description", "varusersframedipaddress", "varusersframedipnetmask", "varusersframedroute", "varusersframedip6address", "varusersframedip6route",
    "varusersvlanid", "varusersexpiration", "varuserssessiontimeout", "varuserslogintime", "varusersamountoftime", "varuserspointoftime",
    "varusersmaxtotaloctets", "varusersmaxtotaloctetstimerange", "varusersmaxbandwidthdown", "varusersmaxbandwidthup", "varusersacctinteriminterval",
    "varuserstopadditionaloptions", "varuserscheckitemsadditionaloptions", "varusersreplyitemsadditionaloptions",
]
NEW_USER = dict.fromkeys(FIELD_ORDER, "")
NEW_USER.update(varuserspasswordencryption="Cleartext-Password", varusersauthmethod="motp", varuserspointoftime="Daily",
                varusersmaxtotaloctetstimerange="daily")
# Fake secrets only
OTP_SECRET = "JBSWY3DPEHPK3PXP"
NEW_OTP_SECRET = "KRUGS4ZANFZSAYJAMZQWWZJAONSWG4TF"


def user_xml(**fields):
    values = dict(NEW_USER, **fields)
    return "<config>{0}</config>".format("".join("<{0}>{1}</{0}>".format(field, values[field]) for field in FIELD_ORDER))


# A Google Authenticator user and a password user, as the web GUI stores them
ALICE = user_xml(varusersusername="alice", varusersmotpenable="on", varusersauthmethod="googleauth", varusersmotpinitsecret=OTP_SECRET,
                 varusersmotppin="1234", varusersmotpoffset="0")
BOB = user_xml(varusersusername="bob", varuserspassword="fake-bob-password", varusersvlanid="30", description="Printer")
USERS = "<freeradius>{0}</freeradius>"
SAVE = "freeradius_settings_resync(false);\nfreeradius_users_resync();"
DELETE = "freeradius_users_resync();"
REDACTED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
PREVIOUS = "(previous value)"
STORED_SECRETS = (OTP_SECRET, "fake-bob-password")


class TestPFSenseFreeRADIUSUserModule(TestPFSenseModule):
    module = pfsense_freeradius_user

    def setUp(self):
        super(TestPFSenseFreeRADIUSUserModule, self).setUp()
        self.write_config(PACKAGE + USERS.format(ALICE + BOB))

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
        return [{child.tag: child.text or "" for child in entry} for entry in ET.parse(self.tmp_file).findall("installedpackages/freeradius/config")]

    def assert_unchanged(self):
        self.assertEqual([entry["varusersusername"] for entry in self.entries()], ["alice", "bob"])
        self.assertEqual(self.entries()[0]["varusersmotpinitsecret"], OTP_SECRET)
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def assert_no_stored_secret(self, result):
        for secret in STORED_SECRETS:
            self.assertNotIn(secret, str(result))
        # The PIN is short: look for it where it would show
        self.assertNotIn("1234", str(result["diff"]) if "diff" in result else "")
        self.assertNotIn("1234", str(result["commands"]))

    def assert_saved(self):
        self.assertIn(SAVE, self.phpshell.call_args[0][0])

    def test_otp_secret_change_and_repeat(self):
        result = self.run_module(changed=True, username="alice", otp_secret=NEW_OTP_SECRET, _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_user 'alice' set otp_secret='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["varusersmotpinitsecret"], PREVIOUS)
        self.assertEqual(result["diff"]["after"]["varusersmotpinitsecret"], REDACTED)
        self.assertNotIn(NEW_OTP_SECRET, str(result))
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[0]["varusersmotpinitsecret"], NEW_OTP_SECRET)
        self.assert_saved()
        self.assertEqual(self.run_module(username="alice", otp_secret=NEW_OTP_SECRET)["commands"], [])

    def test_otp_pin_change(self):
        result = self.run_module(changed=True, username="alice", otp_pin="98765432", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_user 'alice' set otp_pin='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["varusersmotppin"], PREVIOUS)
        self.assertEqual(result["diff"]["after"]["varusersmotppin"], REDACTED)
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[0]["varusersmotppin"], "98765432")

    def test_password_change(self):
        result = self.run_module(changed=True, username="bob", password="fake-new-password", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_user 'bob' set password='{0}'".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["varuserspassword"], PREVIOUS)
        self.assertEqual(result["diff"]["after"]["varuserspassword"], REDACTED)
        self.assertNotIn("fake-new-password", str(result))
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[1]["varuserspassword"], "fake-new-password")

    def test_secrets_kept_when_omitted(self):
        result = self.run_module(changed=True, username="alice", description="Alice", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_user 'alice' set description='Alice'"])
        # The secrets did not change: the same placeholder before and after
        for field in ("varusersmotpinitsecret", "varusersmotppin"):
            self.assertEqual(result["diff"]["before"][field], REDACTED)
            self.assertEqual(result["diff"]["after"][field], REDACTED)
        self.assert_no_stored_secret(result)
        self.assertEqual(self.entries()[0]["varusersmotpinitsecret"], OTP_SECRET)
        self.assertEqual(self.entries()[0]["varusersmotppin"], "1234")

    def test_same_settings_no_change(self):
        result = self.run_module(username="alice", password="", password_encryption="Cleartext-Password", otp=True, otp_method="googleauth",
                                 otp_secret=OTP_SECRET, otp_pin="1234", otp_offset=0, redirection_url="", simultaneous_use="", description="",
                                 framed_ip_address="", framed_ip_netmask="", framed_route="", framed_ipv6_address="", framed_ipv6_route="",
                                 vlan_id="", expiration="", session_timeout="", login_time="", amount_of_time="", amount_of_time_period="daily",
                                 amount_of_traffic="", amount_of_traffic_period="daily", max_bandwidth_down="", max_bandwidth_up="",
                                 acct_interim_interval="", top_attributes=[], check_attributes=[], reply_attributes=[])
        self.assertEqual(result["commands"], [])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_create_otp_user(self):
        result = self.run_module(changed=True, username="carol", otp=True, otp_method="googleauth", otp_secret=NEW_OTP_SECRET, otp_pin="4321",
                                 _ansible_diff=True)
        self.assertEqual(result["commands"], ["create freeradius_user 'carol', password_encryption='Cleartext-Password', otp=True, otp_method='googleauth', "
                                              "otp_secret='{0}', otp_pin='{0}', otp_offset='0', amount_of_time_period='daily', "
                                              "amount_of_traffic_period='daily'".format(REDACTED)])
        self.assertEqual(result["diff"]["after"]["varusersmotpinitsecret"], REDACTED)
        self.assertEqual(result["diff"]["after"]["varusersmotppin"], REDACTED)
        self.assertNotIn(NEW_OTP_SECRET, str(result))
        # Every field of the web GUI, in its order, after the other users; the time offset is 0 with OTP
        entry = self.entries()[2]
        self.assertEqual(list(entry), FIELD_ORDER)
        self.assertEqual(entry, dict(NEW_USER, varusersusername="carol", varusersmotpenable="on", varusersauthmethod="googleauth",
                                     varusersmotpinitsecret=NEW_OTP_SECRET, varusersmotppin="4321", varusersmotpoffset="0"))
        self.assert_saved()

    def test_create_password_user(self):
        result = self.run_module(changed=True, username="dave", password="fake-dave-password")
        self.assertEqual(result["commands"], ["create freeradius_user 'dave', password='{0}', password_encryption='Cleartext-Password', otp=False, "
                                              "otp_method='motp', amount_of_time_period='daily', amount_of_traffic_period='daily'".format(REDACTED)])
        # Without OTP, the web GUI stores the time offset empty
        self.assertEqual(self.entries()[2], dict(NEW_USER, varusersusername="dave", varuserspassword="fake-dave-password"))

    def test_create_without_otp_ignores_offset(self):
        # The web GUI disables the offset input without OTP, so it stores it empty whatever it held
        self.run_module(changed=True, username="dave", password="fake-dave-password", otp=False, otp_offset=0, otp_secret="", otp_pin="")
        self.assertEqual(self.entries()[2]["varusersmotpoffset"], "")

    def test_create_with_every_option(self):
        self.run_module(changed=True, username="erin", password="0123456789abcdef0123456789abcdef", password_encryption="NT-Password-hashed",
                        otp=False, otp_method="googleauth", redirection_url="https://www.example.com/welcome", simultaneous_use="2",
                        description="Erin (guest)", framed_ip_address="192.0.2.50", framed_ip_netmask="255.255.255.0",
                        framed_route="198.51.100.0/24 192.0.2.1 1", framed_ipv6_address="2001:db8:1::/64",
                        framed_ipv6_route="2001:db8:2::/64 2001:db8::1 1 2", vlan_id="guests", expiration="Jan 01 2027", session_timeout="3600",
                        login_time="Wk0855-2305,Sa", amount_of_time="120", amount_of_time_period="weekly", amount_of_traffic="1024",
                        amount_of_traffic_period="monthly", max_bandwidth_down="4294967", max_bandwidth_up="0", acct_interim_interval="600",
                        top_attributes=["DEFAULT Auth-Type = System"], check_attributes=["Max-Daily-Session := 36000", "Calling-Station-Id == x"],
                        reply_attributes=["Class := guest"])
        self.assertEqual(self.entries()[2], dict(
            NEW_USER, varusersusername="erin", varuserspassword="0123456789abcdef0123456789abcdef", varuserspasswordencryption="NT-Password-hashed",
            varusersauthmethod="googleauth", varuserswisprredirectionurl="https://www.example.com/welcome", varuserssimultaneousconnect="2",
            description="Erin (guest)", varusersframedipaddress="192.0.2.50", varusersframedipnetmask="255.255.255.0",
            varusersframedroute="198.51.100.0/24 192.0.2.1 1", varusersframedip6address="2001:db8:1::/64",
            varusersframedip6route="2001:db8:2::/64 2001:db8::1 1 2", varusersvlanid="guests", varusersexpiration="Jan 01 2027",
            varuserssessiontimeout="3600", varuserslogintime="Wk0855-2305,Sa", varusersamountoftime="120", varuserspointoftime="Weekly",
            varusersmaxtotaloctets="1024", varusersmaxtotaloctetstimerange="monthly", varusersmaxbandwidthdown="4294967", varusersmaxbandwidthup="0",
            varusersacctinteriminterval="600", varuserstopadditionaloptions="DEFAULT Auth-Type = System",
            varuserscheckitemsadditionaloptions="Max-Daily-Session := 36000|Calling-Station-Id == x", varusersreplyitemsadditionaloptions="Class := guest"))

    @parameterized.expand([
        ("password_encryption", "MD5-Password", "varuserspasswordencryption", "MD5-Password", "password_encryption='MD5-Password'"),
        ("otp_method", "googleauth", "varusersauthmethod", "googleauth", "otp_method='googleauth'"),
        ("redirection_url", "http://192.0.2.1/", "varuserswisprredirectionurl", "http://192.0.2.1/", "redirection_url='http://192.0.2.1/'"),
        ("simultaneous_use", "1", "varuserssimultaneousconnect", "1", "simultaneous_use='1'"),
        ("description", "", "description", "", "description=''"),
        ("framed_ip_address", "192.0.2.60", "varusersframedipaddress", "192.0.2.60", "framed_ip_address='192.0.2.60'"),
        ("framed_route", "192.0.2.0 192.0.2.1 10", "varusersframedroute", "192.0.2.0 192.0.2.1 10", "framed_route='192.0.2.0 192.0.2.1 10'"),
        ("framed_ipv6_address", "2001:db8::5", "varusersframedip6address", "2001:db8::5", "framed_ipv6_address='2001:db8::5'"),
        ("framed_ipv6_route", "2001:db8:3::/48 2001:db8::1 1", "varusersframedip6route", "2001:db8:3::/48 2001:db8::1 1",
         "framed_ipv6_route='2001:db8:3::/48 2001:db8::1 1'"),
        ("vlan_id", "", "varusersvlanid", "", "vlan_id=''"),
        ("expiration", "Feb 29 2028", "varusersexpiration", "Feb 29 2028", "expiration='Feb 29 2028'"),
        ("session_timeout", "60", "varuserssessiontimeout", "60", "session_timeout='60'"),
        ("login_time", "Al", "varuserslogintime", "Al", "login_time='Al'"),
        ("amount_of_time", "30", "varusersamountoftime", "30", "amount_of_time='30'"),
        ("amount_of_time_period", "forever", "varuserspointoftime", "Forever", "amount_of_time_period='forever'"),
        ("amount_of_traffic", "0", "varusersmaxtotaloctets", "0", "amount_of_traffic='0'"),
        ("amount_of_traffic_period", "weekly", "varusersmaxtotaloctetstimerange", "weekly", "amount_of_traffic_period='weekly'"),
        ("max_bandwidth_down", "1000", "varusersmaxbandwidthdown", "1000", "max_bandwidth_down='1000'"),
        ("max_bandwidth_up", "500", "varusersmaxbandwidthup", "500", "max_bandwidth_up='500'"),
        ("acct_interim_interval", "61", "varusersacctinteriminterval", "61", "acct_interim_interval='61'"),
        ("top_attributes", ["DEFAULT Auth-Type = System", "DEFAULT Group == x"], "varuserstopadditionaloptions",
         "DEFAULT Auth-Type = System|DEFAULT Group == x", "top_attributes='DEFAULT Auth-Type = System|DEFAULT Group == x'"),
        ("check_attributes", ["Max-Daily-Session := 36000"], "varuserscheckitemsadditionaloptions", "Max-Daily-Session := 36000",
         "check_attributes='Max-Daily-Session := 36000'"),
        ("reply_attributes", ["Class := printers"], "varusersreplyitemsadditionaloptions", "Class := printers", "reply_attributes='Class := printers'"),
    ])
    def test_update_option(self, option, value, field, stored, command):
        params = {"username": "bob", option: value}
        result = self.run_module(changed=True, _ansible_diff=True, **params)
        self.assertEqual(result["commands"], ["update freeradius_user 'bob' set {0}".format(command)])
        self.assertEqual(self.entries()[1][field], stored)
        self.assert_no_stored_secret(result)
        self.assert_saved()

    def test_netmask_with_address(self):
        self.run_module(changed=True, username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="255.255.255.252")
        self.assertEqual(self.entries()[1]["varusersframedipnetmask"], "255.255.255.252")

    def test_clear_attributes(self):
        self.write_config(PACKAGE + USERS.format(user_xml(varusersusername="bob", varusersreplyitemsadditionaloptions="Class := a|Class := b")))
        result = self.run_module(changed=True, username="bob", reply_attributes=[])
        self.assertEqual(result["commands"], ["update freeradius_user 'bob' set reply_attributes=''"])
        self.assertEqual(self.entries()[0]["varusersreplyitemsadditionaloptions"], "")

    def test_otp_offset(self):
        result = self.run_module(changed=True, username="alice", otp_offset=-180)
        self.assertEqual(result["commands"], ["update freeradius_user 'alice' set otp_offset='-180'"])
        self.assertEqual(self.entries()[0]["varusersmotpoffset"], "-180")

    def test_turn_otp_off(self):
        # The web GUI disables the secret, PIN and offset inputs without OTP, so it stores them empty
        result = self.run_module(changed=True, username="alice", otp=False, password="fake-alice-password", _ansible_diff=True)
        self.assertEqual(result["commands"], ["update freeradius_user 'alice' set password='{0}', otp=False, otp_secret='', otp_pin='', "
                                              "otp_offset=''".format(REDACTED)])
        self.assertEqual(result["diff"]["before"]["varusersmotpinitsecret"], REDACTED)
        self.assertEqual(result["diff"]["after"]["varusersmotpinitsecret"], "")
        self.assert_no_stored_secret(result)
        entry = self.entries()[0]
        self.assertEqual((entry["varusersmotpenable"], entry["varusersmotpinitsecret"], entry["varusersmotppin"], entry["varusersmotpoffset"]),
                         ("", "", "", ""))
        self.assertEqual(entry["varusersauthmethod"], "googleauth")
        self.assertEqual(entry["varuserspassword"], "fake-alice-password")

    def test_turn_otp_on(self):
        result = self.run_module(changed=True, username="bob", password="", otp=True, otp_method="motp", otp_secret="0123456789abcdef",
                                 otp_pin="0000")
        self.assertEqual(result["commands"], ["update freeradius_user 'bob' set password='', otp=True, otp_secret='{0}', otp_pin='{0}'".format(REDACTED)])
        entry = self.entries()[1]
        self.assertEqual((entry["varuserspassword"], entry["varusersmotpenable"], entry["varusersmotpinitsecret"], entry["varusersmotppin"]),
                         ("", "on", "0123456789abcdef", "0000"))
        # The web GUI keeps the stored offset of an existing user, which FreeRADIUS reads as 0
        self.assertEqual(entry["varusersmotpoffset"], "")

    def test_delete_and_repeat(self):
        result = self.run_module(changed=True, username="alice", state="absent", _ansible_diff=True)
        self.assertEqual(result["commands"], ["delete freeradius_user 'alice'"])
        self.assertEqual(result["diff"]["before"]["varusersmotpinitsecret"], REDACTED)
        self.assertEqual(result["diff"]["before"]["varusersmotppin"], REDACTED)
        self.assert_no_stored_secret(result)
        self.assertEqual([entry["varusersusername"] for entry in self.entries()], ["bob"])
        # As the web GUI does on a deletion, only the users are regenerated
        self.assertIn(DELETE, self.phpshell.call_args[0][0])
        self.assertNotIn("freeradius_settings_resync", self.phpshell.call_args[0][0])
        self.assertEqual(self.run_module(username="alice", state="absent")["commands"], [])

    def test_delete_last_user(self):
        self.write_config(PACKAGE + USERS.format(BOB))
        self.run_module(changed=True, username="bob", state="absent")
        self.assertEqual(self.entries(), [])
        self.assertIn(DELETE, self.phpshell.call_args[0][0])

    def test_check_mode(self):
        self.run_module(changed=True, username="alice", otp_secret=NEW_OTP_SECRET, _ansible_check_mode=True)
        self.assert_unchanged()

    def test_create_root(self):
        # The package is installed but has no user yet
        self.write_config(PACKAGE)
        self.run_module(changed=True, username="bob", password="fake-bob-password")
        self.assertEqual([entry["varusersusername"] for entry in self.entries()], ["bob"])

    @parameterized.expand([
        ("username must not be empty", dict(username="", password="fake")),
        ("username must not contain a double quote or a line break", dict(username='b"ob')),
        ("password must not contain a double quote or a line break", dict(username="bob", password='fake"password')),
        ("vlan_id must not contain a double quote or a line break", dict(username="bob", vlan_id='3"0')),
        # The web GUI trims its inputs and cannot store a line break. A value encrypted from the output of echo ends with one
        ("username must not contain a double quote or a line break", dict(username="dave\n", password="fake")),
        ("password must not contain a double quote or a line break", dict(username="bob", password="fake-password\n")),
        ("vlan_id must not contain a double quote or a line break", dict(username="bob", vlan_id="30\r\n")),
        ("password must not contain a double quote or a line break", dict(username="bob", password="fake\rpassword")),
        ("username must not contain a double quote or a line break", dict(username="carol\n", otp=True, otp_secret=OTP_SECRET, otp_pin="1234")),
        ("otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth",
         dict(username="alice", otp_secret=OTP_SECRET + "\n")),
        ("otp_secret must have at least 16 characters, 0-9 and a-f only, for motp",
         dict(username="new", otp=True, otp_secret="0123456789abcdef\n", otp_pin="1234")),
        ("otp_pin must have 4 to 8 digits", dict(username="alice", otp_pin="1234\n")),
        ("simultaneous_use must be an integer", dict(username="bob", simultaneous_use="2\n")),
        ("login_time may only contain", dict(username="bob", login_time="Al\n")),
        ("description may only contain", dict(username="bob", description="Printer\n")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/24 192.0.2.1 1\n")),
        ("framed_ip_netmask must be a valid subnet mask", dict(username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="255.255.255.0\n")),
        ("framed_ipv6_address must be an IPv6 address or prefix", dict(username="bob", framed_ipv6_address="2001:db8::/64\n")),
        ("username may only contain letters, digits, _, . and - when otp is true",
         dict(username="new user", otp=True, otp_secret=OTP_SECRET, otp_pin="1234")),
        ("password must be empty when otp is true", dict(username="bob", otp=True, otp_secret=OTP_SECRET, otp_pin="1234")),
        ("password must be empty when otp is true", dict(username="alice", password="fake-password")),
        ("otp_secret is required when otp is true", dict(username="new", otp=True, otp_pin="1234")),
        ("otp_pin is required when otp is true", dict(username="new", otp=True, otp_secret="0123456789abcdef")),
        ("otp_secret must have at least 16 characters, 0-9 and a-f only, for motp",
         dict(username="new", otp=True, otp_secret="0123456789abcde", otp_pin="1234")),
        ("otp_secret must have at least 16 characters, 0-9 and a-f only, for motp",
         dict(username="new", otp=True, otp_secret="0123456789ABCDEF", otp_pin="1234")),
        ("otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth",
         dict(username="alice", otp_secret="JBSWY3DPEHPK3PX1")),
        ("otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth",
         dict(username="alice", otp_secret="jbswy3dpehpk3pxp")),
        # The web GUI accepts it, but googleauth.py cannot decode base32 without padding unless it is a multiple of 8 long
        ("otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth",
         dict(username="alice", otp_secret="JBSWY3DPEHPK3PXPJBSW")),
        ("otp_secret must have at least 16 characters, A-Z and 2-7 only, a multiple of 8, for googleauth",
         dict(username="alice", otp_secret="JBSWY3DP")),
        # The method changes, and the stored secret does not fit it
        ("the stored otp_secret must have at least 16 characters, 0-9 and a-f only, for motp", dict(username="alice", otp_method="motp")),
        ("otp_pin must have 4 to 8 digits", dict(username="alice", otp_pin="123")),
        ("otp_pin must have 4 to 8 digits", dict(username="alice", otp_pin="123456789")),
        ("otp_pin must have 4 to 8 digits", dict(username="alice", otp_pin="12a4")),
        ("otp_secret, otp_pin and otp_offset need otp to be true", dict(username="bob", otp_pin="1234")),
        ("otp_secret, otp_pin and otp_offset need otp to be true", dict(username="bob", otp_secret=OTP_SECRET)),
        ("otp_secret, otp_pin and otp_offset need otp to be true", dict(username="alice", otp=False, otp_offset=15)),
        ("otp_offset must be 0 or a multiple of 15 of 2 to 4 digits", dict(username="alice", otp_offset=20)),
        ("otp_offset must be 0 or a multiple of 15 of 2 to 4 digits", dict(username="alice", otp_offset=5)),
        ("otp_offset must be 0 or a multiple of 15 of 2 to 4 digits", dict(username="alice", otp_offset=10005)),
        ("redirection_url must be a valid URL", dict(username="bob", redirection_url="www.example.com")),
        ("redirection_url must be a valid URL", dict(username="bob", redirection_url="http:/welcome")),
        ("redirection_url must be a valid URL", dict(username="bob", redirection_url="http://www.example.com/a b")),
        ("simultaneous_use must be an integer", dict(username="bob", simultaneous_use="-1")),
        ("session_timeout must be an integer", dict(username="bob", session_timeout="1h")),
        ("amount_of_time must be an integer", dict(username="bob", amount_of_time="1.5")),
        ("amount_of_traffic must be an integer", dict(username="bob", amount_of_traffic="-5")),
        ("max_bandwidth_down must be an integer from 0 to 4294967", dict(username="bob", max_bandwidth_down="4294968")),
        ("max_bandwidth_up must be an integer from 0 to 4294967", dict(username="bob", max_bandwidth_up="fast")),
        ("acct_interim_interval must be an integer greater than 60", dict(username="bob", acct_interim_interval="60")),
        ("description may only contain", dict(username="bob", description="Printer <office>")),
        ("login_time may only contain", dict(username="bob", login_time="Wk 0855-2305")),
        ("framed_ip_address must be an IPv4 address", dict(username="bob", framed_ip_address="2001:db8::1")),
        ("framed_ip_netmask must be a valid subnet mask", dict(username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="255.0.255.0")),
        ("framed_ip_netmask must be a valid subnet mask", dict(username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="24")),
        ("framed_ip_netmask must be a valid subnet mask", dict(username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="255.255.255.256")),
        ("framed_ip_netmask must be a valid subnet mask", dict(username="bob", framed_ip_address="192.0.2.60", framed_ip_netmask="255.255.x.0")),
        ("framed_ip_netmask needs framed_ip_address", dict(username="bob", framed_ip_netmask="255.255.255.0")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/24 192.0.2.1")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/24  192.0.2.1 1")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/33 192.0.2.1 1")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/24 192.0.2.0/24 1")),
        ("framed_route must be 'subnet gateway metric...'", dict(username="bob", framed_route="192.0.2.0/24 192.0.2.1 one")),
        ("framed_ipv6_address must be an IPv6 address or prefix", dict(username="bob", framed_ipv6_address="2001:db8::/129")),
        ("framed_ipv6_address must be an IPv6 address or prefix", dict(username="bob", framed_ipv6_address="192.0.2.1")),
        ("framed_ipv6_route must be 'subnet gateway metric...'", dict(username="bob", framed_ipv6_route="2001:db8::/64 192.0.2.1 1")),
        ("expiration must be a date such as 'Jan 01 2027'", dict(username="bob", expiration="2027-01-01")),
        ("expiration must be a date such as 'Jan 01 2027'", dict(username="bob", expiration="Feb 30 2027")),
        ("expiration must be in 1970 or later", dict(username="bob", expiration="Jan 01 1969")),
        ("top_attributes must not contain '|' or line breaks", dict(username="bob", top_attributes=["a | b"])),
        ("check_attributes must not contain '|' or line breaks", dict(username="bob", check_attributes=["a\nb"])),
        ("reply_attributes must not contain '|' or line breaks", dict(username="bob", reply_attributes=["a\rb"])),
    ])
    def test_invalid_option(self, msg, params):
        self.assertIn(msg, self.fail_module(**params)["msg"])
        self.assert_unchanged()

    @parameterized.expand([
        ("update", dict(description="Printer 2")),
        ("delete", dict(state="absent")),
    ])
    def test_duplicate_usernames(self, name, params):
        # The web GUI accepts a second user with the same name: the module must not pick one of them
        self.write_config(PACKAGE + USERS.format(BOB + user_xml(varusersusername="bob", varuserspassword="fake-other-password")))
        self.assertEqual(self.fail_module(username="bob", **params)["msg"], "Found multiple users for 'bob'.")
        self.assertEqual([entry["varuserspassword"] for entry in self.entries()], ["fake-bob-password", "fake-other-password"])
        self.assertFalse(os.path.exists(self.backup_file))
        self.phpshell.assert_not_called()

    def test_package_not_installed(self):
        self.write_config("")
        self.assertIn("Unable to find package freeradius3", self.fail_module(username="bob", description="Printer 2")["msg"])
