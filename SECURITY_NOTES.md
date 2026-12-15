# Security baseline

- 2026-12-06
  - Anonymous GET /recipes returns all recipes, including is_public=false items (e.g. "Secret family hot sauce", id=3).
  - Anonymous PATCH /recipes/2 successfully changes recipe 2 (e.g. title to "Overnight oats (hacked)").
  - Anonymous DELETE /recipes/2 permanently deletes recipe 2; subsequent GET /recipes shows only ids 1 and 3.

## End-to-end security audit – 2026-12-14

### Public recipes listing – PASS (by design)
**Check:** Public read access for recipes  
**Request/Action:** GET /recipes with no Authorization header  

```bash
curl -i http://127.0.0.1:5000/recipes
```  

**Expected:** Public recipes are readable without login; only public data shown  
**Actual:** 200 OK, JSON with only public recipes (`is_public: true`)  
**Result:** PASS (route is intentionally public)


### Safe storage check – PASS
**Check:** Password storage  
**Request/Action:** `sqlite3 recipes.db` → inspect `users` table and `password_hash` column  
**Expected:** Passwords stored as non-plaintext secure hashes (e.g. PBKDF2)  
**Actual:** `password_hash` column present; values like `pbkdf2:sha256:1000000$...`  
**Result:** PASS

### Create recipe requires authentication – PASS
**Check:** Anonymous access to protected write endpoint 
**Request/Action:** `POST /recipes` with JSON body, no `Authorization` header

```bash
curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -d '{"title": "unauth test", "ingredients": "x", "instructions": "y", "is_public": true}' 
```

**Expected:** Request is rejected with 401 UNAUTHORIZED (no token)
**Actual:** 401 UNAUTHORIZED, body: `{"error": "missing or invalid token"}`
**Result:** PASS

### Authenticated create recipe – PASS
**Check:** Authenticated access to protected write endpoint  
**Request/Action:** `POST /recipes` with valid admin JWT in `Authorization` header

Log in to get admin token:

```bash
TOKEN_ADMIN=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie1", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
```

Create recipe with token:

```bash
curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_ADMIN" \
  -d '{"title": "admin-auth-test", "ingredients": "a", "instructions": "b", "is_public": true}'
```

**Expected:** Request succeeds and creates a new recipe (201 CREATED)
**Actual:** 201 CREATED, body: recipe JSON with id 4 and title "admin-auth-test"
**Result:** PASS (authenticated user can create recipes)

### Authenticated user creates private recipe – PASS
**Check:** Regular user can create their own private recipe  
**Request/Action:** `POST /recipes` with valid user JWT in `Authorization` header  

Log in to get user token:

```bash
TOKEN_USER=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie2", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
```

Create private recipe with user token:

```bash
curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_USER" \
  -d '{"title": "user-ownership-test", "ingredients": "u", "instructions": "v", "is_public": false}'
```

**Expected:** Request succeeds and creates a new recipe owned by this user
**Actual:** 201 CREATED, body: recipe JSON with id 5, is_public: false, title "user-ownership-test"
**Result:** PASS (regular user can create private recipes)

### Private recipe readable without authentication – FAIL
**Check:** Access control on private recipe read (single recipe endpoint)  
**Request/Action:** `GET /recipes/5` with no `Authorization` header  

```bash
curl -i http://127.0.0.1:5000/recipes/5
```

**Expected:** Private recipe should not be readable anonymously (401 UNAUTHORIZED or 404)
**Actual:** 200 OK, body includes private recipe (is_public: false)
**Result:** FAIL (private recipe is exposed to unauthenticated users)

### Private recipe no longer readable anonymously (after fix) – PASS
**Check:** Anonymous access to private recipe after applying read-access fix  
**Request/Action:** `GET /recipes/5` with no `Authorization` header  

```bash
curl -i http://127.0.0.1:5000/recipes/5
```

**Expected:** Private recipe should not be readable without authentication (404 or 401)
**Actual:** 404 NOT FOUND, body: {"error": "recipe not found"}
**Result:** PASS (anonymous users can no longer read private recipes)


### Single recipe endpoint does not enforce identity – FAIL
**Check:** Access control on private recipe read (`GET /recipes/<id>`)  
**Request/Action:** `GET /recipes/5` with and without `Authorization` header

As anonymous:
```bash
curl -i http://127.0.0.1:5000/recipes/5
```

With user token:
```bash
curl -i http://127.0.0.1:5000/recipes/5 \
  -H "Authorization: Bearer $TOKEN_USER"
```

With admin token:
```bash
curl -i http://127.0.0.1:5000/recipes/5 \
  -H "Authorization: Bearer $TOKEN_ADMIN"
```

**Expected:** Private recipe should require identity and enforce owner/admin rules
**Actual:** All three requests return 200 OK with the same private recipe (is_public: false)
**Result:** FAIL (single-recipe endpoint does not enforce authentication/authorization)

### Invalid token on protected write – PASS
**Check:** Behavior with invalid JWT on protected endpoint  
**Request/Action:** `POST /recipes` with clearly invalid token in `Authorization` header  

```bash
curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer not-a-real-token" \
  -d '{"title": "bad-token-test", "ingredients": "x", "instructions": "y", "is_public": true}'
```

**Expected:** Request is rejected with 401 UNAUTHORIZED and error about token
**Actual:** 401 UNAUTHORIZED, body: {"error": "invalid token"}
**Result:** PASS (invalid/garbage token is rejected)

### Owner can delete own recipe – PASS
**Check:** Ownership enforcement on delete endpoint  
**Request/Action:** `DELETE /recipes/5` as owning user (`jamie2`)  

```bash
TOKEN_USER=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie2", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -i -X DELETE http://127.0.0.1:5000/recipes/5 \
  -H "Authorization: Bearer $TOKEN_USER"
```
**Expected:** Owner is allowed to delete their own recipe (204 NO CONTENT)
**Actual:** 204 NO CONTENT, no response body
**Result:** PASS (owner delete allowed)

### Admin can delete another user's recipe – PASS
**Check:** Admin/role-based authorization on delete endpoint  
**Request/Action:** `DELETE /recipes/5` as admin user (`jamie1`)  

```bash
TOKEN_ADMIN=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie1", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -i -X DELETE http://127.0.0.1:5000/recipes/5 \
  -H "Authorization: Bearer $TOKEN_ADMIN"
```

**Expected:** Admin is allowed to delete other users' recipes (204 NO CONTENT)
**Actual:** 204 NO CONTENT, no response body
**Result:** PASS (admin delete allowed by policy)

### Anonymous patch of recipe is blocked – PASS
**Check:** Anonymous access to protected update endpoint  
**Request/Action:** `PATCH /recipes/1` with no `Authorization` header  

```bash
curl -i -X PATCH http://127.0.0.1:5000/recipes/1 \
  -H "Content-Type: application/json" \
  -d '{"title": "anon-patch-should-fail"}'
```

  **Expected:** Request is rejected with 401 UNAUTHORIZED (no token)
  **Actual:** 401 UNAUTHORIZED, body: {"missing or invalid token"}
  **Result:** PASS (update requires authentication)

### Admin can update recipe – PASS
**Check:** Authenticated update of recipe by admin  
**Request/Action:** `PATCH /recipes/1` with valid admin JWT in `Authorization` header  

```bash
TOKEN_ADMIN=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie1", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -i -X PATCH http://127.0.0.1:5000/recipes/1 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_ADMIN" \
  -d '{"title": "patch-test-updated"}'
```

**Expected:** Request succeeds and updates recipe (200 OK)
**Actual:** 200 OK, body: updated recipe JSON with id 1 and title "patch-test-updated"
**Result:** PASS (admin update allowed)

### Private recipe readable anonymously (current behavior) – FAIL
**Check:** Anonymous access to newly created private recipe  
**Request/Action:** Create private recipe as user, then fetch it with no token  

Create private recipe:

```bash
TOKEN_USER=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie2", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_USER" \
  -d '{"title": "private-read-test", "ingredients": "secret", "instructions": "hidden", "is_public": false}'
```
Anonymous read of that recipe:

```bash
curl -i http://127.0.0.1:5000/recipes/5
```

**Expected:** Private recipe should not be readable without authentication (401 or 404)
**Actual:** 200 OK, body shows private recipe (is_public: false, title "private-read-test")
**Result:** FAIL (private recipe is exposed to unauthenticated users)

### Anonymous create recipe (regression check) – PASS
**Check:** Anonymous access to protected write endpoint  
**Request/Action:** `POST /recipes` with JSON body, no `Authorization` header  

```bash
curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -d '{"title": "unauth test", "ingredients": "x", "instructions": "y", "is_public": true}'
```

**Expected:** Request is rejected with 401 UNAUTHORIZED (no token)
**Actual:** 401 UNAUTHORIZED, body: {"error": "missing or invalid token"}
**Result:** PASS

*Note: This request previously succeeded when the API was open; it now correctly returns 401 UNAUTHORIZED*

### Non-owner update of recipe is forbidden – PASS
**Check:** Cross-user authorization on update endpoint  
**Request/Action:** `PATCH /recipes/1` as non-owner user (`jamie2`)  

```bash
TOKEN_USER=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie2", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -i -X PATCH http://127.0.0.1:5000/recipes/1 \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_USER" \
  -d '{"title": "cross-user-should-fail"}'
```
**Expected:** Non-owner is blocked from modifying another user's recipe (403 FORBIDDEN)
**Actual:** 403 FORBIDDEN, body: {"error": "forbidden: you cannot modify this recipe"}
**Result: PASS** (cross-user update correctly denied)

### Expired token on protected write – PASS
**Check:** Behavior with expired JWT on protected endpoint  
**Request/Action:** `POST /recipes` with a real but expired admin token  

```bash
# (after temporarily setting exp to a few seconds in /login)

TOKEN_ADMIN=$(curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "jamie1", "password": "secret123"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

# wait > 5 seconds so token is expired

curl -i -X POST http://127.0.0.1:5000/recipes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_ADMIN" \
  -d '{"title": "expired-token-test", "ingredients": "x", "instructions": "y", "is_public": true}'
```
**Expected:** Request is rejected with 401 UNAUTHORIZED and a “token expired” error
**Actual:** 401 UNAUTHORIZED, body: {"error": "token expired"}
**Result:** PASS (expired token correctly rejected on protected route)

### Centralized middleware usage
**Check:** Consistency of authentication/authorization across protected routes  

**Findings:**
- `PATCH /recipes/<id>` and `DELETE /recipes/<id>` both use the shared `@token_required` decorator and `load_recipe_and_require_owner_or_admin`, so token verification and owner/admin checks are fully centralized for update/delete.
- `POST /recipes` is protected (it validates the `Authorization` header and JWT, and uses `owner_id` when creating recipes), but it implements token parsing/verification inline instead of reusing `@token_required`.

**Result:**  
Protected update/delete routes are fully centralized through shared middleware and helpers.  
The create route is correctly protected, but its token-handling logic is duplicated rather than using `@token_required`.