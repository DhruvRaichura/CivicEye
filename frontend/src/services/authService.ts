import api, { TOKEN_STORAGE_KEY } from "./api";
import type { TokenResponse, User } from "../types/auth";

export async function registerUser(
  email: string,
  fullName: string,
  password: string
): Promise<TokenResponse> {
  const { data } = await api.post<TokenResponse>("/api/v1/auth/register", {
    email,
    full_name: fullName,
    password,
  });
  localStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
  return data;
}

export async function loginUser(
  email: string,
  password: string
): Promise<TokenResponse> {
  const { data } = await api.post<TokenResponse>("/api/v1/auth/login", {
    email,
    password,
  });
  localStorage.setItem(TOKEN_STORAGE_KEY, data.access_token);
  return data;
}

export async function fetchCurrentUser(): Promise<User> {
  const { data } = await api.get<User>("/api/v1/auth/me");
  return data;
}

export function logoutUser(): void {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
}
