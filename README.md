# wifi-network-inventory

List the devices on **your** home network from your own computer's ARP
table, label the ones you recognise, and flag unknown MAC addresses.

It is passive and local only: it never scans, pings, or probes the
network. It only reads the ARP / neighbour cache your operating system
already keeps — Linux `/proc/net/arp` (or `ip neigh`), macOS and Windows
`arp -a` — or a saved copy of that output you pass with `--file`.

## Why

"Is someone else on my Wi-Fi?" is hard to answer by eye from raw
`arp -a` output. This tool turns that output into a short inventory,
remembers which MAC addresses are yours (router, laptop, phone,
Raspberry Pi, ...), and calls out anything you have not labelled. It
also notes randomised / locally administered MAC addresses — the kind
phones use for Wi-Fi privacy — so you do not panic over your own phone,
and gives a small vendor hint (Apple, TP-Link, Raspberry Pi, ...) from
the MAC prefix when it recognises one.

Honest limit: an ARP table only lists devices your computer has talked
to recently. It is a snapshot, not a complete census. For the full
picture, compare with your router's connected-devices page.

## Usage

No installation and no dependencies — Python 3 standard library only.

```bash
# Your live ARP table (no known list yet: everything shows UNKNOWN)
python3 wifi_network_inventory.py

# First run: save a template of everything found, label it by hand
python3 wifi_network_inventory.py --init-known known_devices.json
# ... edit known_devices.json, replacing "label me" with real names ...
python3 wifi_network_inventory.py --known known_devices.json

# Bundled sample data (no network access)
python3 wifi_network_inventory.py --sample
python3 wifi_network_inventory.py --sample-clean

# Saved ARP output from another machine of yours
python3 wifi_network_inventory.py --file samples/arp_sample.txt \
    --known samples/known_devices.json

# Machine-readable output
python3 wifi_network_inventory.py --known known_devices.json --json
```

The known-devices list can be a JSON object mapping MAC address to label
(see `samples/known_devices.json`), or plain `MAC,label` lines.

Exit codes: `0` = every device is known, `1` = at least one unknown
device, `2` = usage or file error. That makes it easy to run from a
scheduled job on your own machine and only get alerted on a new device.

## Example run

Real output of `python3 wifi_network_inventory.py --sample`
(the sample data is synthetic):

```text
Wi-Fi / home network inventory (source: bundled sample)
Passive read of your own ARP table - no scanning was done.

  192.168.1.1   50:C7:BF:11:22:33  known    Router
                                   note: vendor hint: TP-Link
  192.168.1.10  00:1B:63:44:55:66  known    My laptop
                                   note: vendor hint: Apple
  192.168.1.12  B8:27:EB:77:88:99  known    Raspberry Pi
                                   note: vendor hint: Raspberry Pi
  192.168.1.23  3C:15:C2:AA:BB:CC  known    My phone
                                   note: vendor hint: Apple
  192.168.1.47  02:4A:91:0D:3E:5F  UNKNOWN  -
                                   note: locally administered / randomised MAC (common for phones using Wi-Fi privacy)

5 device(s): 4 known, 1 unknown.

Findings:
  - Unknown device 192.168.1.47 (02:4A:91:0D:3E:5F) is in your ARP table but not in your known-devices list.
```

## What to do about an unknown device

Most unknowns are innocent: a guest's phone, a smart TV, a game
console, or your own phone presenting a randomised MAC. If you
recognise it, add it to your known-devices list. If you do not, open
your router's connected-devices page, and if it is still a stranger,
change your Wi-Fi password (WPA2/WPA3, long and unique) and reconnect
your own devices.

Keep your real `known_devices.json` private — it names your hardware.
The bundled `.gitignore` already excludes it at the repo root.

## Authorised use only

Run this only on your own computer and your own network, or on systems
you are authorised to administer. It reads only your local ARP cache
and sends nothing anywhere, but inventorying a network that is not
yours is not what it is for.

## License

MIT — see [LICENSE](LICENSE).
