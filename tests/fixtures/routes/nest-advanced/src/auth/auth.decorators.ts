import { applyDecorators, SetMetadata, UseGuards } from "@nestjs/common";

export const IS_PUBLIC_KEY = "isPublic";
export const Anyone = () => SetMetadata(IS_PUBLIC_KEY, true);

export function Auth(...roles: string[]) {
  return applyDecorators(SetMetadata("roles", roles), UseGuards(JwtAuthGuard, RolesGuard));
}
