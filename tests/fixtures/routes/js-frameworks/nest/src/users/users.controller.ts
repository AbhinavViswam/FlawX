import { Body, Controller, Delete, Get, Param, Post, Query, UseGuards } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { ThrottlerGuard } from "@nestjs/throttler";

@Controller("users")
@UseGuards(ThrottlerGuard)
export class UsersController {
  @Get()
  list(@Query("page") page: string, @Query() q: SearchDto) {
    return this.users.find(page, q.term);
  }

  @Get(":id")
  @UseGuards(AuthGuard("jwt"))
  one(@Param("id") id: string) {
    return this.users.one(id);
  }

  @Post()
  @UseGuards(JwtAuthGuard, RolesGuard)
  create(@Body() dto: CreateUserDto) {
    return this.users.create(dto.email, dto.role);
  }

  @Delete(":id")
  remove(@Param("id") id: string) {
    return this.users.remove(id);
  }
}

@UseGuards(JwtAuthGuard)
@Controller({ path: "admin" })
export class AdminController {
  @Get("stats")
  stats() { return {}; }

  @Public()
  @Get("status")
  status() { return "ok"; }
}
