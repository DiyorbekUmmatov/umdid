"""Download the pinned models: python -m face_service.fetch_models"""

from __future__ import annotations

import subprocess

from .model_files import ALL_MODELS, DEFAULT_MODELS_DIR, sha256_file


def main() -> None:
    DEFAULT_MODELS_DIR.mkdir(parents=True, exist_ok=True)
    for model in ALL_MODELS:
        target = DEFAULT_MODELS_DIR / model.name
        if target.is_file() and sha256_file(target) == model.sha256:
            print(f"ok       {model.name}")
            continue
        part = target.with_suffix(".part")
        try:
            # curl uses the system certificate store; python.org builds often lack one.
            subprocess.run(
                ["curl", "--fail", "--silent", "--show-error", "--location",
                 "--proto", "=https", "--proto-redir", "=https",
                 "--max-filesize", str(model.size), "--max-time", "300",
                 "--output", str(part), model.url],
                check=True,
            )
            actual = sha256_file(part)
            if actual != model.sha256:
                raise SystemExit(f"SHA-256 mismatch for {model.name}: got {actual}")
            part.replace(target)
        finally:
            part.unlink(missing_ok=True)
        print(f"fetched  {model.name}")


if __name__ == "__main__":
    main()
