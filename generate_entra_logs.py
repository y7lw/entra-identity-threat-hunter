#!/usr/bin/env python3
"""Generate synthetic Entra ID logs: benign UK corporate activity plus 4 attack chains.

All identities are fictional (contoso-uk.example) and all IP addresses come from
documentation or shared address space, so nothing points at a real host.
"""
from __future__ import annotations

import argparse
import json
import random
import uuid
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

DOMAIN = "contoso-uk.example"
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "sample_logs" / "entra_signin_audit.json"
DEFAULT_START = date(2026, 11, 30)  # a Monday, when the UK is on UTC

# city: (country, latitude, longitude)
PLACES = {
    "London": ("GB", 51.5074, -0.1278), "Manchester": ("GB", 53.4808, -2.2426),
    "Edinburgh": ("GB", 55.9533, -3.1883), "Dublin": ("IE", 53.3498, -6.2603),
    "Amsterdam": ("NL", 52.3676, 4.9041), "Lagos": ("NG", 6.5244, 3.3792),
    "Bucharest": ("RO", 44.4268, 26.1025), "Singapore": ("SG", 1.3521, 103.8198),
    "Ashburn": ("US", 39.0438, -77.4874),
}
OFFICE_IPS = {"London": "203.0.113.10", "Manchester": "203.0.113.20", "Edinburgh": "203.0.113.30"}
VPN_IP = "192.0.2.50"  # geolocates to Amsterdam
APPS = ["Office 365 Exchange Online", "Microsoft Teams", "SharePoint Online",
        "Azure Portal", "OneDrive for Business", "Microsoft 365 Copilot"]
FIRST = ["amelia", "oliver", "sophie", "james", "isla", "harry", "ava", "noah", "freya", "george",
         "grace", "arthur", "lily", "muhammad", "evie", "leo", "poppy", "oscar", "priya", "charlie",
         "ella", "jack", "niamh", "rhys", "aisha", "callum", "zara", "ethan", "maya", "finlay",
         "ruby", "adam", "chloe", "kieran", "hannah", "sam", "imogen", "tom", "leila", "ben"]
LAST = ["hughes", "patel", "clarke", "okafor", "murray", "wilson", "taylor", "evans", "khan", "walker",
        "roberts", "campbell", "jones", "ali", "stewart", "wright", "green", "baker", "shah", "ward",
        "turner", "cooper", "kelly", "price", "begum", "reid", "ahmed", "scott", "singh", "fraser",
        "wood", "brooks", "hall", "byrne", "gray", "young", "fox", "hart", "nasser", "cole"]


def upn(first: str, last: str) -> str:
    return f"{first}.{last}@{DOMAIN}"


class Generator:
    def __init__(self, seed: int, start: date):
        self.rng = random.Random(seed)
        self.start = start
        self.sign_ins: list[dict] = []
        self.audits: list[dict] = []
        cities = ["London"] * 5 + ["Manchester"] * 3 + ["Edinburgh"] * 2
        self.users = {
            upn(f, l): {"name": f"{f.title()} {l.title()}", "city": cities[i % len(cities)],
                        "home_ip": f"100.64.{i}.{self.rng.randint(2, 250)}",
                        "device": self._uuid()}
            for i, (f, l) in enumerate(zip(FIRST, LAST))
        }

    def _uuid(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def at(self, day: int, hour: int, minute: int = 0, second: int = 0) -> datetime:
        base = datetime.combine(self.start + timedelta(days=day), time(), tzinfo=timezone.utc)
        return base + timedelta(hours=hour, minutes=minute, seconds=second)

    @staticmethod
    def stamp(when: datetime) -> str:
        return when.strftime("%Y-%m-%dT%H:%M:%SZ")

    # --- record builders -----------------------------------------------------

    def sign_in(self, when, user, ip=None, city=None, error=0, reason="", app=None,
                protocol="none", risk="none", managed=True, mfa=True):
        info = self.users[user]
        city = city or info["city"]
        country, lat, lon = PLACES[city]
        self.sign_ins.append({
            "id": self._uuid(),
            "createdDateTime": self.stamp(when),
            "userPrincipalName": user,
            "userDisplayName": info["name"],
            "ipAddress": ip or info["home_ip"],
            "location": {"city": city, "countryOrRegion": country,
                         "geoCoordinates": {"latitude": lat, "longitude": lon}},
            "appDisplayName": app or self.rng.choice(APPS),
            "clientAppUsed": "Browser" if protocol == "none" else "Mobile Apps and Desktop clients",
            "authenticationProtocol": protocol,
            "authenticationRequirement": "multiFactorAuthentication" if mfa else "singleFactorAuthentication",
            "deviceDetail": {"deviceId": info["device"] if managed else "",
                             "operatingSystem": "Windows 11" if managed else "Linux",
                             "isManaged": managed, "isCompliant": managed},
            "riskLevelDuringSignIn": risk,
            "status": {"errorCode": error, "failureReason": reason},
        })

    def audit(self, when, activity, actor, ip, targets, category="UserManagement", app=None):
        initiated = ({"app": {"displayName": app}} if app else
                     {"user": {"userPrincipalName": actor, "ipAddress": ip}})
        self.audits.append({
            "id": self._uuid(), "activityDateTime": self.stamp(when),
            "activityDisplayName": activity, "category": category, "result": "success",
            "initiatedBy": initiated, "targetResources": targets,
        })

    def target(self, kind, name, user=None, changes=None, ident=None):
        resource = {"id": ident or self._uuid(), "type": kind, "displayName": name,
                    "modifiedProperties": [{"displayName": n, "oldValue": o, "newValue": v}
                                           for n, o, v in (changes or [])]}
        if user:
            resource["userPrincipalName"] = user
        return resource

    # --- benign activity -----------------------------------------------------

    def benign(self, count: int):
        """Routine working week, including look-alikes that must not alert."""
        names = list(self.users)
        # Victims get their own scripted baseline in attacks(); keeping them out
        # of the special cases avoids accidental overlap with attack windows.
        others = names[4:]
        edge = self._edge_cases(others)
        travellers = {others[0], others[1]}
        pool = [u for u in names if u not in travellers]
        # Victim N is attacked on day N+1 and has no random activity that day.
        attack_day = {user: index + 1 for index, user in enumerate(names[:4])}
        for _ in range(max(count - edge, 0)):
            user = self.rng.choice(pool)
            day = self.rng.choice([d for d in range(5) if d != attack_day.get(user)])
            when = self.at(day, self.rng.randint(7, 18),
                           self.rng.randrange(60), self.rng.randrange(60))
            city = self.users[user]["city"]
            roll = self.rng.random()
            ip = OFFICE_IPS[city] if roll < 0.55 else None
            if roll > 0.93:
                self.sign_in(when, user, ip=VPN_IP, city="Amsterdam")
            else:
                self.sign_in(when, user, ip=ip)
                if self.rng.random() < 0.04:  # mistyped password just before
                    self.sign_in(when - timedelta(seconds=40), user, ip=ip, error=50126,
                                 reason="Invalid username or password.")

    def _edge_cases(self, others: list[str]) -> int:
        before = len(self.sign_ins) + len(self.audits)
        flyer, rail = others[0], others[1]
        # Real travel: London-area user flies to Dublin and back with realistic gaps.
        self.sign_in(self.at(1, 7), flyer, city=self.users[flyer]["city"])
        self.sign_in(self.at(1, 13), flyer, ip="100.65.1.9", city="Dublin")
        self.sign_in(self.at(3, 9), flyer)
        # Train journey inside the UK.
        self.sign_in(self.at(2, 7), rail)
        self.sign_in(self.at(2, 14), rail, ip=OFFICE_IPS["Edinburgh"], city="Edinburgh")
        # Monday-morning typos from the shared office IP, below the spray threshold.
        for i, user in enumerate(others[2:7]):
            self.sign_in(self.at(0, 9, i), user, ip=OFFICE_IPS["London"], error=50126,
                         reason="Invalid username or password.")
        # One accidental MFA denial, then success.
        self.sign_in(self.at(2, 8, 30), others[7], error=500121, reason="MFA denied; user declined the authentication.")
        self.sign_in(self.at(2, 8, 32), others[7])
        # Meeting-room device code sign-in on a managed device in the office.
        self.sign_in(self.at(3, 10), others[8], ip=OFFICE_IPS["London"], city="London",
                     app="Microsoft Teams", protocol="deviceCode")
        # New starter registers MFA and a laptop from the office.
        starter = others[9]
        office = OFFICE_IPS[self.users[starter]["city"]]
        self.sign_in(self.at(0, 9, 30), starter, ip=office)
        self.audit(self.at(0, 9, 40), "User registered security info", starter, office,
                   [self.target("User", self.users[starter]["name"], user=starter)])
        self.audit(self.at(0, 9, 50), "Register device", starter, office,
                   [self.target("Device", "CUK-LT-0412")], category="Device")
        # Low-risk consent, approved secret rotation, PIM activation, harmless CA edit.
        admin = others[10]
        office = OFFICE_IPS[self.users[admin]["city"]]
        self.sign_in(self.at(1, 10), admin, ip=office, app="Azure Portal")
        self.audit(self.at(1, 10, 5), "Consent to application", admin, office,
                   [self.target("ServicePrincipal", "Room Booking",
                                changes=[("ConsentAction.Permissions", "", "User.Read openid profile")])],
                   category="ApplicationManagement")
        self.audit(self.at(1, 10, 15), "Add service principal credentials", admin, office,
                   [self.target("ServicePrincipal", "payroll-sync")], category="ApplicationManagement")
        self.audit(self.at(1, 10, 20), "Add member to role", "", "",
                   [self.target("User", self.users[admin]["name"], user=admin,
                                changes=[("Role.DisplayName", "", '"Security Administrator"')])],
                   category="RoleManagement", app="MS-PIM")
        self.audit(self.at(1, 10, 30), "Update conditional access policy", admin, office,
                   [self.target("Policy", "Require compliant device", changes=[
                       ("ConditionalAccessPolicy", '{"state":"enabled"}', '{"state":"enabled"}')])],
                   category="Policy")
        return len(self.sign_ins) + len(self.audits) - before

    # --- attack chains -------------------------------------------------------

    def attacks(self):
        names = list(self.users)
        self._spray_takeover(names[0], names)
        self._mfa_fatigue(names[1])
        self._device_code_phish(names[2])
        self._admin_takeover(names[3])

    def _baseline(self, when, user):
        self.sign_in(when, user, ip=OFFICE_IPS[self.users[user]["city"]])

    def _spray_takeover(self, victim, names):
        """Chain 1: password spray -> valid account -> attacker adds own MFA method."""
        ip = "198.51.100.23"
        self._baseline(self.at(1, 8, 45), victim)
        targets = names[12:26] + [victim]
        for i, user in enumerate(targets):
            self.sign_in(self.at(1, 9, 10, i * 20), user, ip=ip, city="Lagos", error=50126,
                         reason="Invalid username or password.", managed=False, mfa=False,
                         app="Office 365 Exchange Online")
        self.sign_in(self.at(1, 9, 17), victim, ip=ip, city="Lagos", risk="medium",
                     managed=False, mfa=False, app="Office 365 Exchange Online")
        self.audit(self.at(1, 9, 29), "User registered security info", victim, ip,
                   [self.target("User", self.users[victim]["name"], user=victim)])

    def _mfa_fatigue(self, victim):
        """Chain 2: MFA push bombing -> approval -> self-assigned admin role."""
        ip = "198.51.100.77"
        self._baseline(self.at(2, 11, 0), victim)
        for i in range(8):
            self.sign_in(self.at(2, 11, 40, i * 45), victim, ip=ip, city="Bucharest", error=500121,
                         reason="MFA denied; user declined the authentication.", managed=False)
        self.sign_in(self.at(2, 11, 47), victim, ip=ip, city="Bucharest", risk="high",
                     managed=False, app="Azure Portal")
        self.audit(self.at(2, 11, 58), "Add member to role", victim, ip,
                   [self.target("User", self.users[victim]["name"], user=victim,
                                changes=[("Role.DisplayName", "", '"Exchange Administrator"')])],
                   category="RoleManagement")

    def _device_code_phish(self, victim):
        """Chain 3: device code phishing -> OAuth consent -> rogue device."""
        ip = "198.51.100.140"
        self._baseline(self.at(3, 13, 55), victim)
        self.sign_in(self.at(3, 14, 20), victim, ip=ip, city="Singapore", protocol="deviceCode",
                     risk="medium", managed=False, app="Microsoft Authentication Broker")
        self.audit(self.at(3, 14, 31), "Consent to application", victim, ip,
                   [self.target("ServicePrincipal", "DocuView Secure Reader", changes=[
                       ("ConsentAction.Permissions", "",
                        "Mail.ReadWrite Mail.Send Files.ReadWrite.All offline_access")])],
                   category="ApplicationManagement")
        self.audit(self.at(3, 14, 44), "Register device", victim, ip,
                   [self.target("Device", "DESKTOP-7QK2M9X")], category="Device")

    def _admin_takeover(self, victim):
        """Chain 4: stolen admin account -> app secret -> CA disabled -> backdoor admin."""
        ip = "198.51.100.201"
        self._baseline(self.at(4, 2, 5), victim)
        self.sign_in(self.at(4, 2, 40), victim, ip=ip, city="Ashburn", risk="high",
                     managed=False, app="Azure Portal")
        self.audit(self.at(4, 2, 48), "Add service principal credentials", victim, ip,
                   [self.target("ServicePrincipal", "backup-automation")], category="ApplicationManagement")
        self.audit(self.at(4, 2, 55), "Update conditional access policy", victim, ip,
                   [self.target("Policy", "Require MFA for administrators", changes=[
                       ("ConditionalAccessPolicy", '{"state":"enabled"}', '{"state":"disabled"}')])],
                   category="Policy")
        backdoor = f"svc.helpdesk@{DOMAIN}"
        self.audit(self.at(4, 3, 4), "Add member to role", victim, ip,
                   [self.target("User", "svc.helpdesk", user=backdoor,
                                changes=[("Role.DisplayName", "", '"Global Administrator"')])],
                   category="RoleManagement")

    def bundle(self) -> dict:
        return {
            "signInLogs": sorted(self.sign_ins, key=lambda r: (r["createdDateTime"], r["id"])),
            "auditLogs": sorted(self.audits, key=lambda r: (r["activityDateTime"], r["id"])),
        }


def generate(seed: int = 42, benign: int = 500, start: date = DEFAULT_START,
             include_attacks: bool = True) -> dict:
    """Return a deterministic log bundle for the given arguments."""
    generator = Generator(seed, start)
    generator.benign(benign)
    if include_attacks:
        generator.attacks()
    return generator.bundle()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign", type=int, default=500, help="approximate benign event count")
    parser.add_argument("--start-date", type=date.fromisoformat, default=DEFAULT_START)
    parser.add_argument("--no-attacks", action="store_true", help="benign traffic only")
    args = parser.parse_args()
    data = generate(args.seed, args.benign, args.start_date, not args.no_attacks)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(data['signInLogs'])} sign-in and {len(data['auditLogs'])} audit records to {args.output}")


if __name__ == "__main__":
    main()
