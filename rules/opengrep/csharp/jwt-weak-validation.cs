using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

class T
{
    void Bad(string token, JwtSecurityTokenHandler handler, TokenValidationParameters parameters)
    {
        // ruleid: mrsecscan.csharp.jwt-weak-validation
        var parsed = handler.ReadJwtToken(token);
        // ruleid: mrsecscan.csharp.jwt-weak-validation
        parameters.RequireSignedTokens = false;
        // ruleid: mrsecscan.csharp.jwt-weak-validation
        parameters.ValidateIssuerSigningKey = false;
        var open = new TokenValidationParameters
        {
            ValidateIssuer = true,
            // ruleid: mrsecscan.csharp.jwt-weak-validation
            RequireSignedTokens = false,
            ValidateAudience = true,
        };
        var unsigned = new TokenValidationParameters
        {
            // ruleid: mrsecscan.csharp.jwt-weak-validation
            ValidateIssuerSigningKey = false,
            ValidateLifetime = true,
        };
    }

    void Good(string token, JwtSecurityTokenHandler handler, TokenValidationParameters parameters)
    {
        // ok: mrsecscan.csharp.jwt-weak-validation
        handler.ValidateToken(token, parameters, out _);
        // ok: mrsecscan.csharp.jwt-weak-validation
        parameters.RequireSignedTokens = true;
        // ok: mrsecscan.csharp.jwt-weak-validation
        var strict = new TokenValidationParameters
        {
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            ValidateLifetime = true,
        };
    }
}
