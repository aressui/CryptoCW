
using Microsoft.AspNetCore.Http.Features;
using Server.Data;
using Server.Models;
using Server.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<UserRepository>();
builder.Services.AddSingleton<PasswordService>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<FileRepository>();

builder.WebHost.ConfigureKestrel(options => {
    options.Limits.MaxRequestBodySize = 100 * 1024 * 1024;
});

builder.Services.Configure<FormOptions>(options => {
    options.MultipartBodyLengthLimit = 100 * 1024 * 1024;
});

var app = builder.Build();

Guid? GetUserId(HttpRequest request, TokenService tokens){
    string authorization = request.Headers.Authorization.ToString();

    if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)){
        return null;
    }

    string token = authorization["Bearer ".Length..].Trim();

    return tokens.ValidateToken(token);
}

app.MapGet("/", () => "CryptoCW Server");

app.MapPost("/api/auth/register", async (RegisterRequest request, UserRepository users, PasswordService passwords) => {
    if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrWhiteSpace(request.Password)){
        return Results.BadRequest(new { message = "Логин и пароль обязательны" });
    }

    string login = request.Login.Trim();

    if (login.Length < 3 || login.Length > 32 || login.Any(character => !char.IsLetterOrDigit(character) && character != '_' && character != '-' && character != '.')){
        return Results.BadRequest(new { message = "Логин должен содержать от 3 до 32 символов: буквы, цифры, точку, дефис или нижнее подчёркивание" });
    }

    if (request.Password.Length < 8 || request.Password.Length > 128){
        return Results.BadRequest(new { message = "Пароль должен содержать от 8 до 128 символов" });
    }

    var passwordData = passwords.HashPassword(request.Password);

    User user = new(){
        Id = Guid.NewGuid(),
        Login = login,
        PasswordHash = passwordData.Hash,
        PasswordSalt = passwordData.Salt,
        CreatedAt = DateTime.UtcNow
    };

    bool created = await users.CreateAsync(user);

    if (!created){
        return Results.Conflict(new { message = "Пользователь с таким логином уже существует" });
    }

    return Results.Ok(new { message = "Регистрация прошла успешно" });
});

app.MapPost("/api/auth/login", async (LoginRequest request, UserRepository users, PasswordService passwords, TokenService tokens) => {
    if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrEmpty(request.Password)){
        return Results.BadRequest(new { message = "Логин и пароль обязательны" });
    }

    User? user = await users.FindByLoginAsync(request.Login.Trim());

    if (user == null || !passwords.VerifyPassword(request.Password, user.PasswordHash, user.PasswordSalt)){
        return Results.Unauthorized();
    }

    var tokenData = tokens.CreateToken(user.Id);

    AuthResponse response = new(){
        Token = tokenData.Token,
        Login = user.Login,
        ExpiresAt = tokenData.ExpiresAt
    };

    return Results.Ok(response);
});

app.MapGet("/api/auth/me", async (HttpRequest request, UserRepository users, TokenService tokens) => {
    Guid? userId = GetUserId(request, tokens);

    if (userId == null){
        return Results.Unauthorized();
    }

    User? user = await users.FindByIdAsync(userId.Value);

    if (user == null){
        return Results.Unauthorized();
    }

    return Results.Ok(new { user.Id, user.Login, user.CreatedAt });
});

app.MapPost("/api/auth/logout", (HttpRequest request, TokenService tokens) => {
    string authorization = request.Headers.Authorization.ToString();

    if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)){
        return Results.Unauthorized();
    }

    string token = authorization["Bearer ".Length..].Trim();

    if (tokens.ValidateToken(token) == null){
        return Results.Unauthorized();
    }

    tokens.RevokeToken(token);

    return Results.Ok(new { message = "Выход выполнен успешно" });
});

app.MapPost("/api/files", async (HttpRequest request, TokenService tokens, FileRepository files) => {
    Guid? userId = GetUserId(request, tokens);

    if (userId == null){
        return Results.Unauthorized();
    }

    if (!request.HasFormContentType){
        return Results.BadRequest(new { message = "Ожидается файл в формате multipart/form-data" });
    }

    var form = await request.ReadFormAsync();
    IFormFile? uploadedFile = form.Files.GetFile("file");

    if (uploadedFile == null || uploadedFile.Length == 0){
        return Results.BadRequest(new { message = "Файл не выбран или он пустой" });
    }

    if (uploadedFile.Length > 100 * 1024 * 1024){
        return Results.BadRequest(new { message = "Размер файла не должен превышать 100 МБ" });
    }

    await using Stream stream = uploadedFile.OpenReadStream();
    StoredFile savedFile = await files.SaveAsync(userId.Value, uploadedFile.FileName, stream);

    return Results.Ok(new {
        message = "Файл успешно загружен",
        savedFile.Id,
        savedFile.FileName,
        savedFile.Size,
        savedFile.UploadedAt
    });
}).DisableAntiforgery();

app.MapGet("/api/files", async (HttpRequest request, TokenService tokens, FileRepository files) => {
    Guid? userId = GetUserId(request, tokens);

    if (userId == null){
        return Results.Unauthorized();
    }

    List<StoredFile> userFiles = await files.GetAllAsync(userId.Value);

    return Results.Ok(userFiles.Select(file => new {
        file.Id,
        file.FileName,
        file.StoragePath,
        file.Size,
        file.UploadedAt
    }));
});

app.MapGet("/api/files/{id:guid}", async (Guid id, HttpRequest request, TokenService tokens, FileRepository files) => {
    Guid? userId = GetUserId(request, tokens);

    if (userId == null){
        return Results.Unauthorized();
    }

    StoredFile? file = await files.GetByIdAsync(userId.Value, id);

    if (file == null){
        return Results.NotFound(new { message = "Файл не найден" });
    }

    return Results.File(file.StoragePath, "application/octet-stream", file.FileName);
});

app.MapDelete("/api/files/{id:guid}", async (Guid id, HttpRequest request, TokenService tokens, FileRepository files) => {
    Guid? userId = GetUserId(request, tokens);

    if (userId == null){
        return Results.Unauthorized();
    }

    bool deleted = await files.DeleteAsync(userId.Value, id);

    if (!deleted){
        return Results.NotFound(new { message = "Файл не найден" });
    }

    return Results.Ok(new { message = "Файл успешно удалён" });
});

app.Run();
