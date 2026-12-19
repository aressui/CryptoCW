namespace Server.Models;

public class AuthResponse{
    public string Token { get; set; } = string.Empty;
    public string Login { get; set; } = string.Empty;
    public DateTime ExpiresAt { get; set; }
}
