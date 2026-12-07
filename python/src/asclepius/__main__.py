from asclepius.cli import main


def run() -> int:
    """Entry point for ``python -m asclepius`` and the air-gapped ``.pyz`` binary.

    The bundled-data bootstrap is invoked lazily inside :func:`asclepius.cli.main`
    (only for commands that resolve packs), so ``--version``/``--help`` and
    pack-less commands work even on a read-only host.
    """
    return main()


if __name__ == "__main__":
    raise SystemExit(run())
