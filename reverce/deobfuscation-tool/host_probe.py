"""Capture planned values with the live D3 Frida script."""
from capture_host import ensure_typing_compat, live_main


def main():
    live_main(probe=True)


if __name__ == '__main__':
    main()
