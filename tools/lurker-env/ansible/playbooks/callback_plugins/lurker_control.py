"""Stop a single-target Env play between tasks. Direct playbook runs stay independent."""

import os
import sys
from pathlib import Path

from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "lurker_control"
    CALLBACK_NEEDS_ENABLED = True

    def v2_playbook_on_task_start(self, task, is_conditional):
        root = os.environ.get("LURKER_ENV_CONTROL")
        if not root:
            return
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))
        try:
            from lurker_env.common.control import Aborted, Gate
        finally:
            sys.path.pop(0)

        try:
            Gate(root).checkpoint(require_coordinator=True)
        except Aborted as error:
            self._display.display(str(error))
            raise SystemExit(99) from None
        except (OSError, ValueError) as error:
            self._display.error(f"Cannot read Env control state: {error}")
            raise SystemExit(98) from None
