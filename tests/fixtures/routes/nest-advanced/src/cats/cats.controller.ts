import { Controller, Get, Param, Query, UseGuards } from "@nestjs/common";

@Controller({ path: "cats", version: "3" })
export class CatsController {
  @Get(
    ":id",
  )
  @UseGuards(
    JwtAuthGuard,
  )
  one(
    @Param("id") id: string,
    @Query("fields") fields: string,
  ) {
    return { id, fields };
  }

  @Anyone()
  @Get("open")
  open() {
    return [];
  }
}
