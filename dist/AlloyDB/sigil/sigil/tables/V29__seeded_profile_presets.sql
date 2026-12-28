-- A preset certificate profile is made once. Start-up used to make any preset whose name was missing, so one
-- that was renamed or deleted came back at the next start. The names already given are kept here instead.

CREATE TABLE "SeededProfilePresets" (
    "Name" CHARACTER VARYING(200) NOT NULL,
    "SeededAt" TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT "PK_SeededProfilePresets" PRIMARY KEY ("Name")
);

COMMENT ON TABLE "SeededProfilePresets" IS 'Names of the preset certificate profiles this install has been given; one that is listed is not made again';

COMMENT ON COLUMN "SeededProfilePresets"."Name" IS 'The name the preset came with';

COMMENT ON COLUMN "SeededProfilePresets"."SeededAt" IS 'When the preset was given, or first found already given (UTC)';
