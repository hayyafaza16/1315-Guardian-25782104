import csv
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
DESIRED_STATE_FILE = "desired_state.yaml"
INVENTORY_FILE = "inventory.yaml"


def load_yaml(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def parse_inventory(inv_data):
    devices = []
    all_section = inv_data.get("all", {})
    global_vars = all_section.get("vars", {})
    children = all_section.get("children", {})

    for group_name, group_data in children.items():
        role = "router" if "router" in group_name.lower() else "switch"
        group_vars = {**global_vars, **group_data.get("vars", {})}
        hosts = group_data.get("hosts", {})

        for host_name, host_vars in hosts.items():
            h_vars = {**group_vars, **(host_vars or {})}
            netmiko_params = {
                "device_type": "cisco_ios",
                "host": h_vars.get("ansible_host"),
                "username": h_vars.get("ansible_user"),
                "password": h_vars.get("ansible_password"),
                "secret": h_vars.get("ansible_become_password", h_vars.get("ansible_password")),
            }
            devices.append({
                "name": host_name,
                "role": role,
                "netmiko": netmiko_params,
            })
    return devices


def check_hostname(conn, dev_name, xyz):
    expected = f"{dev_name}-{xyz}"
    prompt = conn.find_prompt().strip()
    actual_host = prompt.rstrip("#>").strip()

    if actual_host == expected:
        return {
            "code": "GS-01",
            "item": "hostname",
            "expected": expected,
            "actual": actual_host,
            "status": "COMPLIANT",
        }
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": f"renamed to {actual_host}",
        "status": "DRIFT",
    }


def check_syslog(conn, syslog_ip):
    expected = f"logging host {syslog_ip}"
    output = conn.send_command("show running-config | include logging host")

    if expected in output:
        return {
            "code": "GS-02",
            "item": "syslog",
            "expected": expected,
            "actual": "present",
            "status": "COMPLIANT",
        }
    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": "missing",
        "status": "DRIFT",
    }


def check_loopback(conn, r_policy):
    lo_cfg = r_policy["loopback"]
    lo_name = lo_cfg["name"]
    exp_ip = lo_cfg["ip"]
    exp_desc = lo_cfg["description"]
    expected = f"up + {exp_ip} + {exp_desc}"

    out = conn.send_command(f"show interfaces {lo_name}")

    if "Invalid input detected" in out or not out.strip():
        return {
            "code": "GS-03",
            "item": lo_name,
            "expected": expected,
            "actual": "missing",
            "status": "DRIFT",
        }

    first_line = out.splitlines()[0] if out.splitlines() else ""
    if "administratively down" in first_line.lower():
        return {
            "code": "GS-03",
            "item": lo_name,
            "expected": expected,
            "actual": "shutdown",
            "status": "DRIFT",
        }

    is_up = f"{lo_name} is up" in first_line
    ip_match = re.search(r"Internet address is (\d+\.\d+\.\d+\.\d+)/", out)
    actual_ip = ip_match.group(1) if ip_match else "no-ip"

    desc_match = re.search(r"Description:\s*(.+)", out)
    actual_desc = desc_match.group(1).strip() if desc_match else "no-description"

    if is_up and actual_ip == exp_ip and actual_desc == exp_desc:
        return {
            "code": "GS-03",
            "item": lo_name,
            "expected": expected,
            "actual": "OK",
            "status": "COMPLIANT",
        }

    reasons = []
    if not is_up:
        reasons.append("down")
    if actual_ip != exp_ip:
        reasons.append(f"ip={actual_ip}")
    if actual_desc != exp_desc:
        reasons.append(f"description={actual_desc}")

    return {
        "code": "GS-03",
        "item": lo_name,
        "expected": expected,
        "actual": ", ".join(reasons),
        "status": "DRIFT",
    }


def check_vlan(conn, s_policy):
    vlan_cfg = s_policy["critical_vlan"]
    vlan_id = str(vlan_cfg["id"])
    exp_name = vlan_cfg["name"]
    item_label = f"VLAN {vlan_id}"

    out = conn.send_command(f"show vlan id {vlan_id}")

    if "not found" in out.lower() or "invalid" in out.lower():
        return {
            "code": "GS-04",
            "item": item_label,
            "expected": exp_name,
            "actual": "missing",
            "status": "DRIFT",
        }

    actual_name = None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == vlan_id:
            actual_name = parts[1]
            break

    if actual_name == exp_name:
        return {
            "code": "GS-04",
            "item": item_label,
            "expected": exp_name,
            "actual": actual_name,
            "status": "COMPLIANT",
        }

    return {
        "code": "GS-04",
        "item": item_label,
        "expected": exp_name,
        "actual": f"renamed to {actual_name}" if actual_name else "missing",
        "status": "DRIFT",
    }


def poll_device(dev, policy):
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]
    dev_name = dev["name"]

    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            checks = [
                check_hostname(conn, dev_name, xyz),
                check_syslog(conn, syslog_ip),
            ]
            if dev["role"] == "router":
                checks.append(check_loopback(conn, policy["router_policy"]))
            else:
                checks.append(check_vlan(conn, policy["switch_policy"]))

            return dev_name, checks, None
    except Exception as e:
        return dev_name, [], str(e)


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        futures = [pool.submit(poll_device, dev, policy) for dev in devices]
        return [f.result() for f in futures]


def main():
    policy = load_yaml(DESIRED_STATE_FILE)
    inv_data = load_yaml(INVENTORY_FILE)
    devices = parse_inventory(inv_data)

    xyz = str(policy["npm_xyz"])
    poll_interval = policy["guardian"]["poll_interval"]
    csv_filename = f"monitoring_log_{xyz}.csv"

    csv_headers = [
        "timestamp", "cycle", "device", "code",
        "item", "expected", "actual", "status", "action"
    ]
    if not os.path.exists(csv_filename):
        with open(csv_filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(csv_headers)

    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {poll_interval}s")

    cycle = 0
    try:
        while True:
            cycle += 1
            cycle_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{cycle_ts}] === cycle {cycle} ===")

            t_start = time.time()
            results = poll_all(devices, policy)
            elapsed = time.time() - t_start
            rows_to_write = []
            for dev_name, checks, err in results:
                if err:
                    print(f"[UNREACHABLE] {dev_name}: {err}")
                    rows_to_write.append([
                        cycle_ts, cycle, dev_name, "ALL",
                        "connection", "reachable", "unreachable", "UNREACHABLE", "NONE"
                    ])
                    continue

                for chk in checks:
                    status = chk["status"]
                    if status == "COMPLIANT":
                        print(f"[OK]    {dev_name:<5} {chk['code']} {chk['item']}")
                    else:
                        print(
                            f"[DRIFT] {dev_name:<5} {chk['code']} {chk['item']}: "
                            f"expected {chk['expected']}, actual {chk['actual']}"
                        )

                    rows_to_write.append([
                        cycle_ts, cycle, dev_name, chk["code"],
                        chk["item"], chk["expected"], chk["actual"], status, "NONE"
                    ])

            with open(csv_filename, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerows(rows_to_write)

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")
            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("\n[STOPPED] Guardian terminated by user.")


if __name__ == "__main__":
    main()
