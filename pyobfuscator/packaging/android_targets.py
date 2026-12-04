"""Pinned Android target metadata shared by native packaging backends."""

from __future__ import annotations

ANDROID_TARGET_CONFIG = {
    'android-arm64-api24': {
        'code': 2,
        'triple': 'aarch64-linux-android24',
        'machine': 183,
        'sysroot_arch': 'aarch64-linux-android',
    },
    'android-x86_64-api24': {
        'code': 3,
        'triple': 'x86_64-linux-android24',
        'machine': 62,
        'sysroot_arch': 'x86_64-linux-android',
    },
}

ANDROID_TARGET_NAMES = frozenset(ANDROID_TARGET_CONFIG)

def android_target_config(target: str) -> dict:
    try:
        return ANDROID_TARGET_CONFIG[target]
    except KeyError:
        raise ValueError('unsupported Android target: {}'.format(target)) from None
