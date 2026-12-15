import { Body, Controller, Get, Post, Query, Version } from "@nestjs/common";

@Controller("users")
export class UsersAdminController {
  @Get()
  @Auth("admin")
  list(@Query("page") page: string) {
    return [];
  }

  @Post()
  @Version("2")
  create(@Body() dto: CreateDto) {
    return dto.name;
  }
}

@Controller("daily")
export class ReportsController {
  @Get()
  daily() {
    return [];
  }
}
