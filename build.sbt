ThisBuild / scalaVersion := "2.13.15"
ThisBuild / organization := "hospital.maternity"

lazy val root = (project in file("."))
  .settings(
    name := "wristband-pairing",
    libraryDependencies ++= Seq(
      "org.scalameta" %% "munit" % "1.0.3" % Test
    ),
    Compile / scalacOptions ++= Seq(
      "-deprecation",
      "-feature",
      "-Xfatal-warnings",
      "-Wconf:cat=deprecation:s"
    )
  )
