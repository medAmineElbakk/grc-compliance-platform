@echo off
rem Demonstration de la blockchain.
docker exec -i grc-database sh -c "psql -q -U $POSTGRES_USER -d $POSTGRES_DB" < "%~dp0falsifier.sql" && echo Resultat modifie dans la base. Cliquer sur Verifier ce rapport.
