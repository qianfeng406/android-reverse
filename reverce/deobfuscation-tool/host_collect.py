"""Capture a target function with the live D1 Frida script."""
from capture_host import ensure_typing_compat, live_main


def main():
    live_main()


if __name__ == '__main__':
    main()
