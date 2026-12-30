"""Installs rules on br0."""
import subprocess


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr}")
    return result.stdout


def install(path, wait=True):
    # The bundle replaces all rules at once. The command returns after OVS has
    # committed it, but cached flows can use the old rules until the revalidators
    # have seen them.
    run("ovs-ofctl", "-O", "OpenFlow14", "--bundle", "replace-flows", "br0", path)
    if wait:
        run("ovs-appctl", "revalidator/wait")


def cached_flows():
    return run("ovs-appctl", "dpif/dump-flows", "br0")
