from django.core.management.base import BaseCommand, CommandError

from detection.sigma import import_path


class Command(BaseCommand):
    help = "Import Sigma rules from a .yml file or a directory (e.g. a clone of SigmaHQ/sigma/rules)."

    def add_arguments(self, parser):
        parser.add_argument("path", nargs="+")

    def handle(self, *args, **opts):
        total_c = total_u = 0
        for path in opts["path"]:
            try:
                c, u, errors = import_path(path)
            except FileNotFoundError as e:
                raise CommandError(str(e)) from e
            total_c, total_u = total_c + c, total_u + u
            for e in errors[:20]:
                self.stderr.write(f"skip {e}")
            if len(errors) > 20:
                self.stderr.write(f"... and {len(errors) - 20} more skipped")
        self.stdout.write(self.style.SUCCESS(f"Sigma rules: {total_c} created, {total_u} updated"))
