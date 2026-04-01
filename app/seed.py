import asyncio
from app.database import AsyncSessionLocal
from sqlalchemy import select
from app.models.role import Role
from app.models.permission import Permission


async def seed():
    async with AsyncSessionLocal() as db:

        # ── Create roles ──
        for name, desc in [
            ("admin",  "Full system access"),
            ("editor", "Can read and write resources"),
            ("viewer", "Read-only access"),
        ]:
            result = await db.execute(select(Role).where(Role.name == name))
            if not result.scalar_one_or_none():
                db.add(Role(name=name, description=desc))
                await db.commit()
                print(f"✓ Role created: {name}")
            else:
                print(f"  Role exists:  {name}")

        # ── Create permissions ──
        perms = [
            ("users",     "read"),
            ("users",     "create"),
            ("users",     "update"),
            ("users",     "delete"),
            ("roles",     "read"),
            ("roles",     "create"),
            ("roles",     "assign"),
            ("audit",     "read"),
            ("resources", "read"),
            ("resources", "write"),
        ]
        for resource, action in perms:
            result = await db.execute(
                select(Permission)
                .where(Permission.resource == resource, Permission.action == action)
            )
            if not result.scalar_one_or_none():
                db.add(Permission(resource=resource, action=action))
                await db.commit()
                print(f"✓ Permission: {resource}:{action}")
            else:
                print(f"  Exists:      {resource}:{action}")

        # ── Assign permissions to roles ──
        admin_perms  = [("users","read"),("users","create"),("users","update"),
                        ("users","delete"),("roles","read"),("roles","create"),
                        ("roles","assign"),("audit","read"),
                        ("resources","read"),("resources","write")]
        editor_perms = [("users","read"),("resources","read"),("resources","write")]
        viewer_perms = [("users","read"),("resources","read")]

        async def assign(role_name, perm_list):
            r = await db.execute(
                select(Role).where(Role.name == role_name)
            )
            role = r.scalar_one_or_none()
            if not role:
                print(f"  Role not found: {role_name}")
                return
            # Load permissions fresh
            from sqlalchemy.orm import selectinload
            r2 = await db.execute(
                select(Role)
                .options(selectinload(Role.permissions))
                .where(Role.name == role_name)
            )
            role = r2.scalar_one()
            for resource, action in perm_list:
                p = await db.execute(
                    select(Permission)
                    .where(Permission.resource == resource,
                           Permission.action == action)
                )
                perm = p.scalar_one_or_none()
                if perm and perm not in role.permissions:
                    role.permissions.append(perm)
            await db.commit()
            print(f"✓ Permissions assigned to: {role_name}")

        await assign("admin",  admin_perms)
        await assign("editor", editor_perms)
        await assign("viewer", viewer_perms)

        print("\n✓ Seeding complete!")


if __name__ == "__main__":
    asyncio.run(seed())