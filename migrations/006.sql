ALTER TABLE observations DROP CONSTRAINT observations_pkey,
 ADD PRIMARY KEY(document,source,environment,host,image,observed,kind,platform);
