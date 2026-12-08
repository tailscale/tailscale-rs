{-# LANGUAGE OverloadedStrings #-}

-- | Run a dummy HTTP server on the tailnet accessible at `$IP:8080`.
--
-- This is a direct port of the `tailscale` crate's axum example using Warp as the webserver.
module Main (main) where

import Control.Exception (bracket, catch, IOException)
import Control.Concurrent (forkIO)
import Control.Concurrent.MVar
import Data.IORef
import Data.List as L
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import System.FilePath (joinPath, (</>), takeExtension)
import System.Environment (lookupEnv)
import Paths_tailscale as P

import Data.IP
import qualified Data.ByteString as BL

import qualified Network.Tailscale.Device as Dev
import Network.Tailscale
import Network.Tailscale.HTTP.Warp
import Network.Tailscale.TCP.Listener (listen, close)
import qualified Network.Wai.Handler.Warp as Warp
import Network.Wai (responseLBS, pathInfo, Application, Response, responseFile)
import Network.HTTP.Types (status200, status404)

main :: IO ()
main = do
    wait <- newEmptyMVar

    -- Unfortunate hiccup: because the current @ts_ffi@ bindings are blocking and use `safe` C FFI,
    -- they block the rest of the Haskell runtime on the thread they're executing in. Notably,
    -- if this is the main thread, this includes signal handlers, so we need to fork tailscale-rs
    -- off on its own to be able to catch ^C (or wait for any tailnet I/O before the handler will
    -- unblock and be able to execute).
    _ <- forkIO $ do
        _ <- runConn
        putMVar wait ()

    takeMVar wait


runConn :: IO ()
runConn = do
    authKey <- lookupEnv "TS_AUTH_KEY"
    cfg <- config
    Dev.with (Dev.connect cfg authKey) $
        \dev -> do
            _ <- initTracing

            isAuthed <- Dev.isAuthorized dev
            _ <- putStrLn $ "auth state: " <> show isAuthed

            ipv4 <- Dev.ipv4Addr dev
            ipv6 <- Dev.ipv6Addr dev

            _ <- putStrLn $ "ipv4: " <> show ipv4
            _ <- putStrLn $ "ipv6: " <> show ipv6

            let listener = listen dev $ toSockAddr (IPv4 ipv4, 8080)
            cnt <- newIORef 0

            bracket listener close $ \l ->
                runWarp Warp.defaultSettings l $ app cnt

app :: IORef Int -> Application
app cnt request respond = do
    resp <- case pathInfo request of
        [] -> index
        ["index.html"] -> index
        ["count"] -> count cnt
        assetPath@("assets" : _) -> asset assetPath
        _ -> pure notFound

    respond resp

relativeFile :: FilePath -> IO FilePath
relativeFile path = P.getDataFileName $ "examples" </> "http" </> path

index :: IO Response
index = do
    indexFile <- relativeFile "index.html"

    pure $ responseFile
        status200
        [("Content-Type", "text/html")]
        indexFile
        Nothing

asset :: [T.Text] -> IO Response
asset path = do
    let
        path' = joinPath (L.map T.unpack path) :: FilePath
        mime = case takeExtension path' of
            ".jpg" -> "image/jpeg"
            ".png" -> "image/png"
            ".css" -> "text/css"
            ".js" -> "application/javascript"
            ".html" -> "text/html"
            _ -> "application/octet-stream"

        respondPath :: IO Response
        respondPath = do
            path'' <- relativeFile path' :: IO FilePath

            pure $ responseFile
                status200
                [("Content-Type", mime)]
                path''
                Nothing

    catch respondPath $ \(_e :: IOException) -> pure notFound

count :: IORef Int -> IO Response
count cnt = do
    n <- atomicModifyIORef' cnt (\c -> let c' = c + 1 in (c', c'))
    let n' = BL.fromStrict $ TE.encodeUtf8 $ T.pack $ show $ n

    pure $ responseLBS
        status200
        [("Content-Type", "application/json")] $
        "{\"count\": " <> n' <> "}"

notFound :: Response
notFound = responseLBS
    status404
    [("Content-Type", "text/plain")]
    "404 not found"

config :: IO Dev.Config
config = do
    controlUrl <- lookupEnv "TS_CONTROL_URL"

    pure $ Dev.defaultConfig
        { Dev.controlServerUrl = controlUrl
        }
