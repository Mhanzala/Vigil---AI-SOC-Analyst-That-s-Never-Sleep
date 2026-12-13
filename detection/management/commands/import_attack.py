import json

from django.core.management.base import BaseCommand

from detection.models import AttackTechnique


class Command(BaseCommand):
    help = ("Load MITRE ATT&CK techniques from a STIX bundle, e.g. enterprise-attack.json "
            "from github.com/mitre/cti.")

    def add_arguments(self, parser):
        parser.add_argument("bundle")

    def handle(self, *args, **opts):
        with open(opts["bundle"], encoding="utf-8") as f:
            bundle = json.load(f)
        n = 0
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked"):
                continue
            ext = next((r for r in obj.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)
            if not ext or not ext.get("external_id", "").startswith("T"):
                continue
            tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                       if p.get("kill_chain_name") == "mitre-attack"]
            AttackTechnique.objects.update_or_create(
                id=ext["external_id"],
                defaults=dict(
                    name=obj.get("name", ""),
                    tactics=tactics,
                    is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
                    deprecated=bool(obj.get("x_mitre_deprecated")),
                ),
            )
            n += 1
        self.stdout.write(self.style.SUCCESS(f"ATT&CK techniques loaded: {n}"))
