import subprocess

from aspm_cli.utils.logger import Logger
from aspm_cli.utils.subprocess_utils import utf8_text


def _image_exists_locally(image: str) -> bool:
    result = subprocess.run(
        ["docker", "image", "inspect", image],
        capture_output=True,
        **utf8_text(),
    )
    return result.returncode == 0


def docker_pull(image: str, platform: str = None, mask=str):
    """Pull a Docker image, or use it if already present locally. `mask` is applied to every message."""
    if _image_exists_locally(image):
        Logger.get_logger().debug(mask(f"Using local Docker image: {image}"))
        return

    Logger.get_logger().debug(mask(f"Pulling Docker image: {image}"))
    cmd = ["docker", "pull"]
    if platform:
        cmd.extend(["--platform", platform])
    cmd.append(image)
    result = subprocess.run(cmd, capture_output=True, **utf8_text())

    if result.returncode != 0:
        Logger.get_logger().error(mask(f"Failed to pull image {image}"))
        Logger.get_logger().error(mask(result.stderr))
        raise RuntimeError(mask(f"Failed to pull image: {image}"))

    Logger.get_logger().debug(mask(result.stdout))
    Logger.get_logger().debug(mask(f"Successfully pulled image: {image}"))