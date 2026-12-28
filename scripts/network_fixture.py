# SPDX-License-Identifier: Apache-2.0
"""Generate closed AnTT goals for every IPv6 prefix against ipaddress."""
from ipaddress import IPv6Address, IPv6Network


def main():
    address = IPv6Address("2001:db8:abc:deff:ffff:ffff:ffff:fffe")
    for width in range(129):
        block = IPv6Network((address, width), strict=False)
        lo, hi = int(block.network_address), int(block.broadcast_address)
        for n, point in enumerate((lo, hi, lo - 1, hi + 1)):
            if not 0 <= point < 2**128:
                continue
            match = "true" if IPv6Address(point) in block else "false"
            name = f"prefix_case_{width}_{n}"
            print(f"pub {name} : prefix 6 {point} {int(address)} {width} ≡ {match}")
            print(f"{name} = refl")


if __name__ == "__main__":
    main()
