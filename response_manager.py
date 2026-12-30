
import subprocess
import ipaddress
import ctypes


# =================================
# CONFIGURATION
# =================================

RULE_PREFIX = "NetworkIDS_Block_"


# =================================
# CHECK ADMINISTRATOR PRIVILEGES
# =================================

def is_admin():

    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0

    except Exception:
        return False


# =================================
# VALIDATE IP ADDRESS
# =================================

def validate_ip(ip):

    try:
        address = ipaddress.ip_address(ip)

        if address.is_unspecified or address.is_multicast:
            return False

        if address.is_loopback:
            return False

        return True

    except ValueError:
        return False


# =================================
# CHECK EXISTING FIREWALL RULE
# =================================

def check_blocked(ip):

    rule_name = RULE_PREFIX + ip

    command = [
        "netsh",
        "advfirewall",
        "firewall",
        "show",
        "rule",
        "name=" + rule_name
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    return result.returncode == 0 and "No rules match" not in result.stdout


# =================================
# BLOCK IP ADDRESS
# =================================

def block_ip(ip):

    if not validate_ip(ip):

        print("\nInvalid or unsupported IP address!")
        return

    if not is_admin():

        print("\nPlease run VS Code as Administrator.")
        return

    if check_blocked(ip):

        print("\nThis IP is already blocked.")
        return

    rule_name = RULE_PREFIX + ip

    print("\nIP Address:", ip)

    confirmation = input(
        "Are you sure you want to block this IP? (yes/no): "
    )

    if confirmation.lower() != "yes":

        print("\nBlocking cancelled.")
        return

    command = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=" + rule_name,
        "dir=in",
        "action=block",
        "remoteip=" + ip,
        "enable=yes",
        "profile=any"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode == 0:

        print("\n[ SUCCESS ] IP blocked successfully!")

    else:

        print("\n[ ERROR ] Could not create firewall rule.")
        print(result.stderr or result.stdout)


# =================================
# REMOVE BLOCK RULE
# =================================

def unblock_ip(ip):

    if not validate_ip(ip):

        print("\nInvalid IP address!")
        return

    if not is_admin():

        print("\nPlease run VS Code as Administrator.")
        return

    rule_name = RULE_PREFIX + ip

    if not check_blocked(ip):

        print("\nNo NetworkIDS blocking rule found.")
        return

    confirmation = input(
        "Remove the NetworkIDS block for " + ip + "? (yes/no): "
    )

    if confirmation.lower() != "yes":

        print("\nUnblocking cancelled.")
        return

    command = [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=" + rule_name
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode == 0:

        print("\n[ SUCCESS ] Firewall rule removed!")

    else:

        print("\n[ ERROR ] Could not remove firewall rule.")
        print(result.stderr or result.stdout)


# =================================
# MAIN MENU
# =================================

def main():

    print("\n========================================")
    print("       NETWORKIDS RESPONSE MANAGER")
    print("========================================")

    while True:

        print("\n1. Block an IP address")
        print("2. Unblock a NetworkIDS IP rule")
        print("3. Check IP blocking status")
        print("4. Exit")

        choice = input("\nEnter your choice: ")

        if choice == "1":

            ip = input("Enter IP address to block: ")
            block_ip(ip)

        elif choice == "2":

            ip = input("Enter IP address to unblock: ")
            unblock_ip(ip)

        elif choice == "3":

            ip = input("Enter IP address to check: ")

            if not validate_ip(ip):
                print("\nInvalid IP address!")

            elif check_blocked(ip):
                print("\nNetworkIDS blocking rule exists.")

            else:
                print("\nNo NetworkIDS blocking rule found.")

        elif choice == "4":

            print("\nExiting Response Manager...")
            break

        else:

            print("\nInvalid choice! Try again.")


if __name__ == "__main__":
    main()
