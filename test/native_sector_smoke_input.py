def native_score(value: int) -> int:
    return value * 3 + 1

def native_prefix() -> str:
    return "native-sector"

def render(value):
    return "{}:{}".format(native_prefix(), native_score(value))

if __name__ == "__main__":
    print(render(7))
