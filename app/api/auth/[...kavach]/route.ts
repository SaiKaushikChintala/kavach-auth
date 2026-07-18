import { handlers } from "@/lib/auth/handlers"

import { kavach } from "@/kavach.config"

export const { GET, POST, PATCH, DELETE } = handlers(kavach)
