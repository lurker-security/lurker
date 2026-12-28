type Scope = "sessionStorage" | "localStorage"

export function read(scope: Scope, key: string) {
  try {
    return window[scope].getItem(key)
  } catch {
    return null
  }
}

export function remember(scope: Scope, key: string, value: string) {
  try {
    window[scope].setItem(key, value)
  } catch {
    // Browsers can deny storage. The open tab still has the value in memory.
  }
}
