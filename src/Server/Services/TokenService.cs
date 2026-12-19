using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Server.Services;

public class TokenService{
    private readonly ConcurrentDictionary<string, TokenInfo> _tokens = new();
    private readonly TimeSpan _tokenLifetime = TimeSpan.FromHours(24);

    public (string Token, DateTime ExpiresAt) CreateToken(Guid userId){
        string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        DateTime expiresAt = DateTime.UtcNow.Add(_tokenLifetime);

        _tokens[token] = new TokenInfo(userId, expiresAt);

        return (token, expiresAt);
    }

    public Guid? ValidateToken(string token){
        if (!_tokens.TryGetValue(token, out TokenInfo? tokenInfo)){
            return null;
        }

        if (tokenInfo.ExpiresAt <= DateTime.UtcNow){
            _tokens.TryRemove(token, out _);
            return null;
        }

        return tokenInfo.UserId;
    }

    public void RevokeToken(string token){
        _tokens.TryRemove(token, out _);
    }

    private record TokenInfo(Guid UserId, DateTime ExpiresAt);
}
