# auth-challenge

### Quick test flow (Git Bash)

#### Signup:

```
curl -X POST http://localhost:3000/signup \
 -H "Content-Type: application/json" \
 -d '{"username":"test","password":"1234"}'
 ```

#### Login:

```
curl -X POST http://localhost:3000/login \
 -H "Content-Type: application/json" \
 -d '{"username":"test","password":"1234"}'
```

#### Profile:

```
curl http://localhost:3000/profile -H "Authorization: Bearer <token>"
```