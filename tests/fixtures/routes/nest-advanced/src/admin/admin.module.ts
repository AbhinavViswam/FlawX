import { Module } from "@nestjs/common";

@Module({ controllers: [UsersAdminController] })
export class AdminModule {}

@Module({ controllers: [ReportsController] })
export class ReportsModule {}
