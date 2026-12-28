"""Read local module settings even when the installed collection lacks from_toml."""

import tomllib


class FilterModule:
    def filters(self):
        return {"lurker_from_toml": tomllib.loads}
