"""Synthetic landmark tracks: a 3D head versus flat and bent pictures of it.

Units are eye distances. x points to the image right, y down, z towards the camera.
"""

import math

import numpy as np

HEAD = np.array([[-0.5, 0, 0], [0.5, 0, 0], [0, 0.6, 0.42], [-0.38, 1.0, -0.05], [0.38, 1.0, -0.05]])
ANGLES = {"CENTER": (0, 0), "LEFT": (25, 0), "RIGHT": (-25, 0), "UP": (0, -18), "DOWN": (0, 18)}


def flat():
    picture = HEAD.copy()
    picture[:, 2] = 0
    return picture


def curled(radius):
    """A photo bent around a vertical axis, its middle towards the camera."""
    picture = flat()
    picture[:, 2] = np.sqrt(radius**2 - picture[:, 0] ** 2) - radius
    return picture


def rotation(yaw, pitch):
    a, b = math.radians(yaw), math.radians(pitch)
    ry = np.array([[math.cos(a), 0, math.sin(a)], [0, 1, 0], [-math.sin(a), 0, math.cos(a)]])
    rx = np.array([[1, 0, 0], [0, math.cos(b), math.sin(b)], [0, -math.sin(b), math.cos(b)]])
    return rx @ ry


def project(model, yaw, pitch, rng, noise=0.015, distance=8.0, pixels=75.0):
    pivot = np.array([0, 0.5, -1.2])  # the neck, behind the face
    moved = (model - pivot) @ rotation(yaw, pitch).T + pivot
    depth = distance - moved[:, 2]
    points = pixels * 8 * moved[:, :2] / depth[:, None] + 320
    return points + rng.normal(0, noise * pixels, points.shape)


def capture(model, steps, rng, noise=0.015, amount=1.0):
    """What a camera would report while `model` follows `steps`. amount=0: it stays still."""
    result = []
    for name in steps:
        yaw, pitch = ANGLES[name]
        views = [project(model, amount * yaw + rng.normal(0, 2), amount * pitch + rng.normal(0, 2),
                         rng, noise) for _ in range(2)]
        result.append((name, views))
    return result
