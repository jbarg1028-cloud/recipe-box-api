# Security baseline

- 2026-12-06
  - Anonymous GET /recipes returns all recipes, including is_public=false items (e.g. "Secret family hot sauce", id=3).
  - Anonymous PATCH /recipes/2 successfully changes recipe 2 (e.g. title to "Overnight oats (hacked)").
  - Anonymous DELETE /recipes/2 permanently deletes recipe 2; subsequent GET /recipes shows only ids 1 and 3.