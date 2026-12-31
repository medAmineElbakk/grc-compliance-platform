@echo off
rem Demonstration de la blockchain.
docker exec -i grc-database sh -c "psql -q -U $POSTGRES_USER -d $POSTGRES_DB" < "%~dp0retablir.sql" && echo Resultat original remis dans la base.
