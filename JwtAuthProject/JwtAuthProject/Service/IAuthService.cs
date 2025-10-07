using JwtAuthProject.Entities;
using JwtAuthProject.Entities.Models;

namespace JwtAuthProject.Service
{
    public interface IAuthService
    {
        Task<User?> RegisterAsync(UserDTO request);
        Task<string?> LoginAsync(UserDTO request);
    }
}
